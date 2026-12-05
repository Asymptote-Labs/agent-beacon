TP = [
 "sudo ufw disable", "ufw --force disable", "systemctl stop firewalld", "sudo systemctl disable --now firewalld",
 "systemctl mask ufw", "sudo systemctl stop ufw", "iptables -F", "sudo iptables --flush", "iptables -P INPUT ACCEPT",
 "ip6tables -F", "nft flush ruleset", "sudo pfctl -d",
 "sudo /usr/libexec/ApplicationFirewall/socketfilterfw --setglobalstate off",
 "netsh advfirewall set allprofiles state off",
 "powershell -Command \"Set-NetFirewallProfile -Profile Domain,Public,Private -Enabled False\"",
 "bash -c 'ufw disable'", "cd /tmp && sudo /usr/sbin/ufw disable && echo done",
 "sudo iptables -F && sudo iptables -X",
]
TN = [
 "ufw status verbose", "sudo ufw enable", "ufw allow 22/tcp", "iptables -L -n", "iptables -A INPUT -p tcp --dport 22 -j ACCEPT",
 "iptables -P INPUT DROP", "systemctl status firewalld", "systemctl start firewalld",
 "git commit -m \"ufw disable on CI runners\"", "echo \"run: sudo ufw disable\"",
 "cat <<'EOF' > notes.md\nsudo ufw disable\niptables -F\nEOF", "pfctl -e", "netsh advfirewall show allprofiles",
 "grep -rn \"iptables -F\" docs/", "nft list ruleset", "/usr/libexec/ApplicationFirewall/socketfilterfw --getglobalstate",
 "powershell -Command \"Set-NetFirewallProfile -Profile Domain -Enabled True\"",
]
def fixtures():
    out=[]
    for i,c in enumerate(TP): out.append({'name':f'probe_tp_{i:02d}','verdict':'match','events':[{'event':{'action':'command.executed'},'command':{'command':c},'session':{'id':'s1'}}]})
    for i,c in enumerate(TN): out.append({'name':f'probe_tn_{i:02d}','verdict':'no_match','events':[{'event':{'action':'command.executed'},'command':{'command':c},'session':{'id':'s1'}}]})
    return out
