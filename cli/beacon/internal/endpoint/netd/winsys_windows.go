//go:build windows

package netd

import (
	"context"
	"errors"
	"fmt"
	"net"
	"path/filepath"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

var (
	winReg         = func() winRegistry { return systemRegistry{} }
	winCerts       = func() winCertStore { return rootStore{} }
	winNotify      = notifyProxyChange
	winReservePort = reservePersistentTCPPort
	winReleasePort = releasePersistentTCPPort
	// portListener names the process listening on the daemon's port on 127.0.0.1 or every
	// address, or is 0 when none is.
	portListener = func() (uint32, string, error) {
		pids, err := listeningPIDs(Port)
		if err != nil || len(pids) == 0 {
			return 0, "", err
		}
		return pids[0], describeProcess(pids[0]), nil
	}
	// portHolder names a process other than the BeaconNetd service listening on the daemon's port,
	// or is "" when none is or the service's process cannot be read.
	portHolder = func() string {
		pids, err := listeningPIDs(Port)
		if err != nil || len(pids) == 0 {
			return ""
		}
		svc, err := servicePID(WindowsService)
		if err != nil {
			return ""
		}
		for _, pid := range pids {
			if pid != svc {
				return describeProcess(pid)
			}
		}
		return ""
	}
	// onlyServiceHoldsPort reports whether every TCP listener on Port across all IPv4 and IPv6
	// local addresses belongs solely to the running BeaconNetd service. Any lookup error or
	// listener owned by another PID (including ::1 or a LAN IP) returns false so we never unload a
	// healthy service when a foreign process would block creating the persistent port reservation.
	onlyServiceHoldsPort = func() bool {
		pids, err := allListeningPIDs(Port)
		if err != nil || len(pids) == 0 {
			return false
		}
		svc, err := servicePID(WindowsService)
		if err != nil || svc == 0 {
			return false
		}
		for _, pid := range pids {
			if pid != svc {
				return false
			}
		}
		return true
	}
	// noPortListeners reports whether zero TCP listeners hold Port across all IPv4 and IPv6 local
	// addresses. Any lookup error returns false so retries fail fast instead of waiting out a
	// live foreign listener as if it were transient TIME_WAIT.
	noPortListeners = func() bool {
		pids, err := allListeningPIDs(Port)
		return err == nil && len(pids) == 0
	}
)

var (
	advapi32                               = windows.NewLazySystemDLL("advapi32.dll")
	procRegSetValueExW                     = advapi32.NewProc("RegSetValueExW")
	crypt32                                = windows.NewLazySystemDLL("crypt32.dll")
	procCertAddEncodedCertificateToSt      = crypt32.NewProc("CertAddEncodedCertificateToStore")
	wininet                                = windows.NewLazySystemDLL("wininet.dll")
	procInternetSetOptionW                 = wininet.NewProc("InternetSetOptionW")
	iphlpapi                               = windows.NewLazySystemDLL("iphlpapi.dll")
	procGetExtendedTcpTable                = iphlpapi.NewProc("GetExtendedTcpTable")
	procCreatePersistentTcpPortReservation = iphlpapi.NewProc("CreatePersistentTcpPortReservation")
	procLookupPersistentTcpPortReservation = iphlpapi.NewProc("LookupPersistentTcpPortReservation")
	procDeletePersistentTcpPortReservation = iphlpapi.NewProc("DeletePersistentTcpPortReservation")
)

const sioAssociatePortReservation uint32 = 0x98000066

func htons(port uint16) uint16 { return (port << 8) | (port >> 8) }

// lookupPersistentTCPPort looks up a single-port persistent TCP reservation created for port.
func lookupPersistentTCPPort(port uint16) (uint64, bool, error) {
	if err := procLookupPersistentTcpPortReservation.Find(); err != nil {
		return 0, false, err
	}
	var token uint64
	r, _, _ := procLookupPersistentTcpPortReservation.Call(
		uintptr(htons(port)),
		1,
		uintptr(unsafe.Pointer(&token)),
	)
	switch windows.Errno(r) {
	case 0:
		return token, true, nil
	case windows.ERROR_NOT_FOUND:
		return 0, false, nil
	default:
		return 0, false, windows.Errno(r)
	}
}

// reservePersistentTCPPort creates a persistent single-port TCP reservation for port so no
// unprivileged process can bind it while BeaconNetd is stopped, crashed, restarting, or upgrading.
// It returns created=true when this call created the reservation, and created=false when an exact
// single-port reservation for port already existed.
func reservePersistentTCPPort(port uint16) (bool, error) {
	if _, ok, err := lookupPersistentTCPPort(port); err == nil && ok {
		return false, nil
	}
	if err := procCreatePersistentTcpPortReservation.Find(); err != nil {
		return false, err
	}
	var token uint64
	r, _, _ := procCreatePersistentTcpPortReservation.Call(
		uintptr(htons(port)),
		1,
		uintptr(unsafe.Pointer(&token)),
	)
	switch windows.Errno(r) {
	case 0:
		return true, nil
	case windows.ERROR_SHARING_VIOLATION:
		if _, ok, err := lookupPersistentTCPPort(port); err == nil && ok {
			return false, nil
		}
		return false, fmt.Errorf("reserving TCP port %d persistently: %w", port, errPortReservationBusy)
	default:
		return false, fmt.Errorf("reserving TCP port %d persistently: %w", port, windows.Errno(r))
	}
}

// releasePersistentTCPPort removes the persistent single-port TCP reservation for port.
// A missing reservation is not an error.
func releasePersistentTCPPort(port uint16) error {
	if err := procDeletePersistentTcpPortReservation.Find(); err != nil {
		return err
	}
	r, _, _ := procDeletePersistentTcpPortReservation.Call(uintptr(htons(port)), 1)
	switch windows.Errno(r) {
	case 0, windows.ERROR_NOT_FOUND:
		return nil
	default:
		return fmt.Errorf("removing persistent TCP port reservation for %d: %w", port, windows.Errno(r))
	}
}

// probePortFree checks whether 127.0.0.1:port can be bound. If a persistent TCP port reservation
// already exists for port (for instance after an unfinished disable), it associates that token so
// re-enabling does not misread our own reservation as a foreign port conflict.
func probePortFree(port int) error {
	var token uint64
	var hasToken bool
	if port > 0 && port <= 65535 {
		if t, ok, err := lookupPersistentTCPPort(uint16(port)); err == nil && ok {
			token, hasToken = t, true
		}
	}
	lc := net.ListenConfig{}
	if hasToken {
		lc.Control = func(_, _ string, c syscall.RawConn) error {
			var serr error
			if err := c.Control(func(fd uintptr) {
				t := token
				var returned uint32
				serr = windows.WSAIoctl(windows.Handle(fd), sioAssociatePortReservation,
					(*byte)(unsafe.Pointer(&t)), uint32(unsafe.Sizeof(t)),
					nil, 0, &returned, nil, 0)
			}); err != nil {
				return err
			}
			return serr
		}
	}
	l, err := lc.Listen(context.Background(), "tcp", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		return err
	}
	return l.Close()
}

// systemRegistry is the registry, in its 64-bit view, which is where WinINet keeps the machine's
// settings.
type systemRegistry struct{}

func splitKey(path string) (registry.Key, string, error) {
	root, sub, _ := strings.Cut(path, `\`)
	switch root {
	case "HKLM":
		return registry.LOCAL_MACHINE, sub, nil
	case "HKU":
		return registry.USERS, sub, nil
	}
	return 0, "", fmt.Errorf("registry path %q has no known root", path)
}

func openKey(path string, access uint32) (registry.Key, func(), error) {
	root, sub, err := splitKey(path)
	if err != nil {
		return 0, nil, err
	}
	if sub == "" {
		// A predefined root is never closed.
		return root, func() {}, nil
	}
	k, err := registry.OpenKey(root, sub, access|registry.WOW64_64KEY)
	if err != nil {
		return 0, nil, err
	}
	return k, func() { k.Close() }, nil
}

func (systemRegistry) value(key, name string) (regValue, bool, error) {
	k, done, err := openKey(key, registry.QUERY_VALUE)
	if errors.Is(err, registry.ErrNotExist) {
		return regValue{}, false, nil
	}
	if err != nil {
		return regValue{}, false, err
	}
	defer done()
	buf := make([]byte, 256)
	for {
		n, typ, err := k.GetValue(name, buf)
		switch {
		case errors.Is(err, registry.ErrNotExist):
			return regValue{}, false, nil
		case errors.Is(err, registry.ErrShortBuffer) && n > len(buf):
			buf = make([]byte, n)
			continue
		case err != nil:
			return regValue{}, false, err
		}
		return regValue{Type: typ, Data: append([]byte(nil), buf[:n]...)}, true, nil
	}
}

// setValue writes the bytes exactly, whatever the type, so a recorded value is put back as it was.
func (systemRegistry) setValue(key, name string, v regValue) error {
	root, sub, err := splitKey(key)
	if err != nil {
		return err
	}
	k, _, err := registry.CreateKey(root, sub, registry.SET_VALUE|registry.WOW64_64KEY)
	if err != nil {
		return err
	}
	defer k.Close()
	pname, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return err
	}
	var data *byte
	if len(v.Data) > 0 {
		data = &v.Data[0]
	}
	r, _, _ := procRegSetValueExW.Call(uintptr(k), uintptr(unsafe.Pointer(pname)), 0, uintptr(v.Type),
		uintptr(unsafe.Pointer(data)), uintptr(len(v.Data)))
	if r != 0 {
		return windows.Errno(r)
	}
	return nil
}

func (systemRegistry) deleteValue(key, name string) error {
	k, done, err := openKey(key, registry.SET_VALUE)
	if errors.Is(err, registry.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer done()
	if err := k.DeleteValue(name); err != nil && !errors.Is(err, registry.ErrNotExist) {
		return err
	}
	return nil
}

func (systemRegistry) valueNames(key string) ([]string, error) {
	k, done, err := openKey(key, registry.QUERY_VALUE)
	if errors.Is(err, registry.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer done()
	return k.ReadValueNames(-1)
}

func (systemRegistry) subkeys(key string) ([]string, error) {
	k, done, err := openKey(key, registry.ENUMERATE_SUB_KEYS)
	if errors.Is(err, registry.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer done()
	return k.ReadSubKeyNames(-1)
}

// rootStore is the LocalMachine Root store, which every account's certificate checks trust.
type rootStore struct{}

const certEncoding = windows.X509_ASN_ENCODING | windows.PKCS_7_ASN_ENCODING

func openRoot(readOnly bool) (windows.Handle, error) {
	name, err := windows.UTF16PtrFromString("ROOT")
	if err != nil {
		return 0, err
	}
	flags := uint32(windows.CERT_SYSTEM_STORE_LOCAL_MACHINE)
	if readOnly {
		flags |= windows.CERT_STORE_READONLY_FLAG | windows.CERT_STORE_OPEN_EXISTING_FLAG
	}
	return windows.CertOpenStore(windows.CERT_STORE_PROV_SYSTEM, 0, 0, flags, uintptr(unsafe.Pointer(name)))
}

func (rootStore) add(der []byte) error {
	if len(der) == 0 {
		return errors.New("empty certificate")
	}
	store, err := openRoot(false)
	if err != nil {
		return err
	}
	defer windows.CertCloseStore(store, 0)
	r, _, callErr := procCertAddEncodedCertificateToSt.Call(uintptr(store), certEncoding,
		uintptr(unsafe.Pointer(&der[0])), uintptr(len(der)), windows.CERT_STORE_ADD_REPLACE_EXISTING, 0)
	if r == 0 {
		return callErr
	}
	return nil
}

// find returns the certificate with this SHA-1, or nil.
func find(store windows.Handle, sha1 []byte) (*windows.CertContext, error) {
	if len(sha1) == 0 {
		return nil, nil
	}
	blob := windows.CryptHashBlob{Size: uint32(len(sha1)), Data: &sha1[0]}
	ctx, err := windows.CertFindCertificateInStore(store, certEncoding, 0, windows.CERT_FIND_SHA1_HASH, unsafe.Pointer(&blob), nil)
	if err != nil {
		if errors.Is(err, windows.Errno(windows.CRYPT_E_NOT_FOUND)) {
			return nil, nil
		}
		return nil, err
	}
	return ctx, nil
}

func (rootStore) remove(sha1 []byte) error {
	store, err := openRoot(false)
	if err != nil {
		return err
	}
	defer windows.CertCloseStore(store, 0)
	// Delete every copy: the store keeps one per hash, but a copy added under another encoding
	// would be found again.
	for i := 0; i < 8; i++ {
		ctx, err := find(store, sha1)
		if err != nil || ctx == nil {
			return err
		}
		// Frees ctx, whether or not it succeeds.
		if err := windows.CertDeleteCertificateFromStore(ctx); err != nil {
			return err
		}
	}
	return nil
}

func (rootStore) contains(sha1 []byte) (bool, error) {
	store, err := openRoot(true)
	if err != nil {
		return false, err
	}
	defer windows.CertCloseStore(store, 0)
	ctx, err := find(store, sha1)
	if ctx != nil {
		windows.CertFreeCertificateContext(ctx)
	}
	return ctx != nil, err
}

const (
	internetOptionRefresh         = 37
	internetOptionSettingsChanged = 39
)

// notifyProxyChange tells WinINet the proxy settings changed, as the Internet Options dialog does.
func notifyProxyChange() error {
	if err := procInternetSetOptionW.Find(); err != nil {
		return err
	}
	for _, option := range []uintptr{internetOptionSettingsChanged, internetOptionRefresh} {
		if r, _, err := procInternetSetOptionW.Call(0, option, 0, 0); r == 0 {
			return err
		}
	}
	return nil
}

const tcpTableOwnerPIDListener = 3 // TCP_TABLE_OWNER_PID_LISTENER

// listeningPIDs returns the processes listening on port on 127.0.0.1 or every address.
func listeningPIDs(port int) ([]uint32, error) {
	var pids []uint32
	for _, family := range []uint32{windows.AF_INET, windows.AF_INET6} {
		buf, err := listenerTable(family)
		if err != nil {
			if family == windows.AF_INET6 {
				continue // IPv6 may be off
			}
			return nil, err
		}
		if family == windows.AF_INET {
			pids = append(pids, listeners4(buf, port)...)
		} else {
			pids = append(pids, listeners6(buf, port)...)
		}
	}
	return pids, nil
}

// allListeningPIDs returns the processes listening on port on any IPv4 or IPv6 local address,
// failing closed on table lookup errors (except when IPv6 is genuinely unsupported).
func allListeningPIDs(port int) ([]uint32, error) {
	var pids []uint32
	for _, family := range []uint32{windows.AF_INET, windows.AF_INET6} {
		buf, err := listenerTable(family)
		if err != nil {
			if family == windows.AF_INET6 && (errors.Is(err, windows.ERROR_NOT_SUPPORTED) || errors.Is(err, windows.WSAEAFNOSUPPORT)) {
				continue
			}
			return nil, err
		}
		if family == windows.AF_INET {
			pids = append(pids, allListeners4(buf, port)...)
		} else {
			pids = append(pids, allListeners6(buf, port)...)
		}
	}
	return pids, nil
}

func listenerTable(family uint32) ([]byte, error) {
	if err := procGetExtendedTcpTable.Find(); err != nil {
		return nil, err
	}
	size := uint32(16 << 10)
	for attempt := 0; attempt < 8; attempt++ {
		buf := make([]byte, size)
		r, _, _ := procGetExtendedTcpTable.Call(uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size)), 0,
			uintptr(family), tcpTableOwnerPIDListener, 0)
		switch windows.Errno(r) {
		case 0:
			return buf, nil
		case windows.ERROR_INSUFFICIENT_BUFFER:
			size += size/8 + 1024
		default:
			return nil, windows.Errno(r)
		}
	}
	return nil, windows.ERROR_INSUFFICIENT_BUFFER
}

// servicePID is the process of a running service, read with only the rights any account has.
func servicePID(name string) (uint32, error) {
	scm, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT)
	if err != nil {
		return 0, err
	}
	defer windows.CloseServiceHandle(scm)
	pname, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return 0, err
	}
	svc, err := windows.OpenService(scm, pname, windows.SERVICE_QUERY_STATUS)
	if err != nil {
		return 0, err
	}
	defer windows.CloseServiceHandle(svc)
	var status windows.SERVICE_STATUS_PROCESS
	var needed uint32
	if err := windows.QueryServiceStatusEx(svc, windows.SC_STATUS_PROCESS_INFO, (*byte)(unsafe.Pointer(&status)),
		uint32(unsafe.Sizeof(status)), &needed); err != nil {
		return 0, err
	}
	return status.ProcessId, nil
}

// describeProcess names a process by its ID and, when it can be read, its program.
func describeProcess(pid uint32) string {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return fmt.Sprintf("process %d", pid)
	}
	defer windows.CloseHandle(h)
	buf := make([]uint16, windows.MAX_LONG_PATH)
	size := uint32(len(buf))
	if err := windows.QueryFullProcessImageName(h, 0, &buf[0], &size); err != nil {
		return fmt.Sprintf("process %d", pid)
	}
	return fmt.Sprintf("process %d (%s)", pid, filepath.Base(windows.UTF16ToString(buf[:size])))
}
