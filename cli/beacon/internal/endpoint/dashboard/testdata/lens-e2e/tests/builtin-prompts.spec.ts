import { expect, test } from '@playwright/test';

test('prompts: each turn shows commands, files, tools, MCP calls, and failures', async ({ page }) => {
  // The shared fixture predates prompt_id capture. Keep its real events and add the turn identifier
  // that current runtimes project into lens data, without changing the fixture for every e2e test.
  await page.route('**/api/lens-data?*', async (route) => {
    const response = await route.fetch();
    const data = await response.json();
    data.trace.events.forEach((event: any) => { event.prompt_id = 'fixture-turn'; });
    await route.fulfill({ response, json: data });
  });
  await page.goto('/session.html?id=failing&lens=prompts');
  let frame = page.frameLocator('iframe.lens-frame');
  await expect(frame.locator('#root')).toBeVisible();
  await expect(frame.locator('#summary')).toHaveText('1 prompt in this trace.');
  await expect(frame.locator('.turn h2')).toHaveText('Prompt 1');
  await expect(frame.locator('.turn pre')).toContainText('Fix the flaky retry test');
  await expect(frame.locator('.section', { hasText: 'Commands' })).toContainText('go test ./... (exit 1)');
  await expect(frame.locator('.section', { hasText: 'Files' })).toContainText('edited /work/api/b.go');
  await expect(frame.locator('.section', { hasText: 'Tools' })).toContainText('Edit /work/api/a.go');
  await expect(frame.locator('.section', { hasText: 'MCP calls' })).toContainText('github / create_issue');
  await expect(frame.locator('.section', { hasText: 'Failures' })).toContainText('tool_execution_failed');
  await expect(frame.locator('.counts')).toContainText('1 file');
  await expect(frame.locator('.counts')).not.toContainText('1 files');

  await page.goto('/session.html?id=mcpish&lens=prompts');
  frame = page.frameLocator('iframe.lens-frame');
  await expect(frame.locator('.section', { hasText: 'MCP calls' })).toContainText('linear / list_teams');
  await expect(frame.locator('.section', { hasText: 'Failures' })).toContainText('linear / list_teams: tool_execution_failed');
});

test('prompts: prompt-less events stay in Session start with an explanatory note', async ({ page }) => {
  await page.goto('/session.html?id=ompmcp&lens=prompts');
  const frame = page.frameLocator('iframe.lens-frame');
  await expect(frame.locator('#summary')).toHaveText('No prompts were reported for this trace.');
  await expect(frame.locator('#notes')).toContainText('runtime reported no prompts');
  await expect(frame.locator('.turn h2')).toHaveText('Session start');
  const calls = frame.locator('.section', { hasText: 'MCP calls' });
  await expect(calls).toContainText('beacon-managed / beacon_lookup');
  await expect(calls.locator('li')).toHaveCount(1);
  await expect(frame.locator('.section', { hasText: 'Tools' })).toHaveCount(0);
});

test('prompts: an empty trace has a clear empty state', async ({ page }) => {
  await page.route('**/api/lens-data?*', async (route) => {
    const response = await route.fetch();
    const data = await response.json();
    data.trace.events = [];
    data.trace.summary.event_count = 0;
    await route.fulfill({ response, json: data });
  });
  await page.goto('/session.html?id=rich&lens=prompts');
  const frame = page.frameLocator('iframe.lens-frame');
  await expect(frame.locator('#summary')).toHaveText('No prompts or events were reported for this trace.');
  await expect(frame.locator('.turn')).toHaveCount(0);
});

test('prompts: unretained prompt text shows its retention facts as text', async ({ page }) => {
  await page.route('**/api/lens-data?*', async (route) => {
    const response = await route.fetch();
    const data = await response.json();
    const prompt = data.trace.events.find((event: any) => event.type === 'user_message');
    prompt.content = { included: false, retention: 'metadata', bytes: 2048, hash: 'sha256:prompt', redacted: true };
    await route.fulfill({ response, json: data });
  });
  await page.goto('/session.html?id=rich&lens=prompts');
  const frame = page.frameLocator('iframe.lens-frame');
  await expect(frame.locator('.turn').first()).toContainText(
    '(prompt text redacted · retention metadata · 2,048 bytes · sha256:prompt)',
  );
  await expect(frame.locator('.turn').first().locator('pre')).toHaveCount(0);
});

test('prompts: a missing prompt event keeps its prompt ID group', async ({ page }) => {
  await page.route('**/api/lens-data?*', async (route) => {
    const response = await route.fetch();
    const data = await response.json();
    data.trace.events = data.trace.events.filter((event: any) => event.type !== 'user_message');
    data.trace.events.forEach((event: any) => { event.prompt_id = 'missing-prompt'; });
    data.trace.summary.event_count = data.trace.events.length;
    await route.fulfill({ response, json: data });
  });
  await page.goto('/session.html?id=rich&lens=prompts');
  const frame = page.frameLocator('iframe.lens-frame');
  await expect(frame.locator('#summary')).toHaveText('1 prompt in this trace.');
  await expect(frame.locator('.turn')).toContainText('(prompt event not reported)');
});

test('prompts: long activity is capped and a truncated bundle is disclosed', async ({ page }) => {
  await page.route('**/api/lens-data?*', async (route) => {
    const response = await route.fetch();
    const data = await response.json();
    data.trace.events = Array.from({ length: 350 }, (_, i) => ({
      id: `command-${i}`, number: i + 1, timestamp: '2026-06-16T08:00:00Z', type: 'command',
      action: 'command.executed', prompt_id: 'bulk', command: { command: `step ${i}`, exit_code: 0 },
    }));
    data.trace.summary.event_count = 400;
    data.truncated = true;
    await route.fulfill({ response, json: data });
  });
  await page.goto('/session.html?id=rich&lens=prompts');
  const frame = page.frameLocator('iframe.lens-frame');
  await expect(frame.locator('.section', { hasText: 'Commands' }).locator('li')).toHaveCount(300);
  await expect(frame.locator('#notes')).toContainText('Showing 1 of 1 group and 300 of 350 activity rows.');
  await expect(frame.locator('#notes')).toContainText('trace bundle was truncated');
});

test('prompts: user messages without prompt IDs start inferred turns', async ({ page }) => {
  await page.route('**/api/lens-data?*', async (route) => {
    const response = await route.fetch();
    const data = await response.json();
    data.trace.events = [
      { id: 's', number: 1, timestamp: '2026-06-16T08:00:00Z', type: 'session', action: 'session.started' },
      { id: 'u1', number: 2, timestamp: '2026-06-16T08:00:01Z', type: 'user_message', action: 'prompt.submitted', content: { included: true, text: 'first hook prompt' } },
      { id: 'c1', number: 3, timestamp: '2026-06-16T08:00:02Z', type: 'command', action: 'command.executed', command: { command: 'one', exit_code: 0 } },
      { id: 'u2', number: 4, timestamp: '2026-06-16T08:00:03Z', type: 'user_message', action: 'prompt.submitted', content: { included: true, text: 'second hook prompt' } },
      { id: 'c2', number: 5, timestamp: '2026-06-16T08:00:04Z', type: 'command', action: 'command.executed', command: { command: 'two', exit_code: 0 } },
    ];
    data.trace.summary.event_count = data.trace.events.length;
    await route.fulfill({ response, json: data });
  });
  await page.goto('/session.html?id=rich&lens=prompts');
  const frame = page.frameLocator('iframe.lens-frame');
  await expect(frame.locator('#summary')).toHaveText('2 prompts in this trace.');
  await expect(frame.locator('.turn h2')).toHaveText(['Session start', 'Prompt 1', 'Prompt 2']);
  await expect(frame.locator('.turn').nth(1)).toContainText('first hook prompt');
  await expect(frame.locator('.turn').nth(1)).toContainText('one');
  await expect(frame.locator('.turn').nth(2)).toContainText('second hook prompt');
  await expect(frame.locator('.turn').nth(2)).toContainText('two');
});

test('prompts: a hook prompt adopts the prompt ID reported by its actions', async ({ page }) => {
  await page.route('**/api/lens-data?*', async (route) => {
    const response = await route.fetch();
    const data = await response.json();
    data.trace.events = [
      { id: 'u', number: 1, timestamp: '2026-06-16T08:00:00Z', type: 'user_message', action: 'prompt.submitted', content: { included: true, text: 'hook prompt' } },
      { id: 'c', number: 2, timestamp: '2026-06-16T08:00:01Z', type: 'command', action: 'command.executed', prompt_id: 'turn-one', command: { command: 'echo joined', exit_code: 0 } },
    ];
    data.trace.summary.event_count = data.trace.events.length;
    await route.fulfill({ response, json: data });
  });
  await page.goto('/session.html?id=rich&lens=prompts');
  const frame = page.frameLocator('iframe.lens-frame');
  await expect(frame.locator('#summary')).toHaveText('1 prompt in this trace.');
  await expect(frame.locator('.turn')).toHaveCount(1);
  await expect(frame.locator('.turn')).toContainText('hook prompt');
  await expect(frame.locator('.turn')).toContainText('echo joined');
  await expect(frame.locator('.turn')).not.toContainText('(prompt event not reported)');
});

test('prompts: an ID-stamped user message starts a new turn after an inferred prompt', async ({ page }) => {
  await page.route('**/api/lens-data?*', async (route) => {
    const response = await route.fetch();
    const data = await response.json();
    data.trace.events = [
      { id: 'u1', number: 1, timestamp: '2026-06-16T08:00:00Z', type: 'user_message', action: 'prompt.submitted', content: { included: true, text: 'inferred prompt' } },
      { id: 'u2', number: 2, timestamp: '2026-06-16T08:00:01Z', type: 'user_message', action: 'prompt.submitted', prompt_id: 'turn-two', content: { included: true, text: 'identified prompt' } },
      { id: 'c2', number: 3, timestamp: '2026-06-16T08:00:02Z', type: 'command', action: 'command.executed', prompt_id: 'turn-two', command: { command: 'echo second', exit_code: 0 } },
    ];
    data.trace.summary.event_count = data.trace.events.length;
    await route.fulfill({ response, json: data });
  });
  await page.goto('/session.html?id=rich&lens=prompts');
  const frame = page.frameLocator('iframe.lens-frame');
  const turns = frame.locator('.turn');
  await expect(frame.locator('#summary')).toHaveText('2 prompts in this trace.');
  await expect(turns).toHaveCount(2);
  await expect(turns.nth(0)).toContainText('inferred prompt');
  await expect(turns.nth(0)).not.toContainText('echo second');
  await expect(turns.nth(1)).toContainText('identified prompt');
  await expect(turns.nth(1)).toContainText('echo second');
});

test('prompts: consecutive hook prompts adopt their own action IDs', async ({ page }) => {
  await page.route('**/api/lens-data?*', async (route) => {
    const response = await route.fetch();
    const data = await response.json();
    data.trace.events = [
      { id: 'u1', number: 1, timestamp: '2026-06-16T08:00:00Z', type: 'user_message', action: 'prompt.submitted', content: { included: true, text: 'first hook prompt' } },
      { id: 'c1', number: 2, timestamp: '2026-06-16T08:00:01Z', type: 'command', action: 'command.executed', prompt_id: 'turn-one', command: { command: 'echo first', exit_code: 0 } },
      { id: 'u2', number: 3, timestamp: '2026-06-16T08:00:02Z', type: 'user_message', action: 'prompt.submitted', content: { included: true, text: 'second hook prompt' } },
      { id: 'c2', number: 4, timestamp: '2026-06-16T08:00:03Z', type: 'command', action: 'command.executed', prompt_id: 'turn-two', command: { command: 'echo second', exit_code: 0 } },
    ];
    data.trace.summary.event_count = data.trace.events.length;
    await route.fulfill({ response, json: data });
  });
  await page.goto('/session.html?id=rich&lens=prompts');
  const frame = page.frameLocator('iframe.lens-frame');
  const turns = frame.locator('.turn');
  await expect(frame.locator('#summary')).toHaveText('2 prompts in this trace.');
  await expect(turns).toHaveCount(2);
  await expect(turns.nth(0)).toContainText('first hook prompt');
  await expect(turns.nth(0)).toContainText('echo first');
  await expect(turns.nth(0)).not.toContainText('echo second');
  await expect(turns.nth(1)).toContainText('second hook prompt');
  await expect(turns.nth(1)).toContainText('echo second');
});

test('prompts: a tool call follows the prompt ID reported by any copy', async ({ page }) => {
  await page.route('**/api/lens-data?*', async (route) => {
    const response = await route.fetch();
    const data = await response.json();
    data.trace.events = [
      { id: 'u1', number: 1, timestamp: '2026-06-16T08:00:00Z', type: 'user_message', action: 'prompt.submitted', prompt_id: 'one', content: { included: true, text: 'first' } },
      { id: 'u2', number: 2, timestamp: '2026-06-16T08:00:01Z', type: 'user_message', action: 'prompt.submitted', prompt_id: 'two', content: { included: true, text: 'second' } },
      { id: 'hook', number: 3, timestamp: '2026-06-16T08:00:02Z', type: 'tool_result', action: 'tool.failed', tool_call_id: 'shared', tool: { name: 'Read', path: 'a.go' }, error: { type: 'tool_execution_failed' } },
      { id: 'otlp', number: 4, timestamp: '2026-06-16T08:00:02Z', type: 'tool_result', action: 'tool.failed', tool_call_id: 'shared', prompt_id: 'one', tool: { name: 'Read', path: 'a.go' }, error: { type: 'tool_execution_failed' } },
    ];
    data.trace.summary.event_count = data.trace.events.length;
    await route.fulfill({ response, json: data });
  });
  await page.goto('/session.html?id=rich&lens=prompts');
  const turns = page.frameLocator('iframe.lens-frame').locator('.turn');
  await expect(turns.nth(0).locator('.section', { hasText: 'Failures' }).locator('li')).toHaveCount(1);
  await expect(turns.nth(1).locator('.section', { hasText: 'Failures' })).toHaveCount(0);
});

test('prompts: a late event from an earlier prompt does not move following ID-less activity', async ({ page }) => {
  await page.route('**/api/lens-data?*', async (route) => {
    const response = await route.fetch();
    const data = await response.json();
    data.trace.events = [
      { id: 'u1', number: 1, timestamp: '2026-06-16T08:00:00Z', type: 'user_message', action: 'prompt.submitted', prompt_id: 'one', content: { included: true, text: 'first' } },
      { id: 'boundary', number: 2, timestamp: '2026-06-16T08:00:01Z', type: 'command', action: 'command.executed', prompt_id: 'two', command: { command: 'start second', exit_code: 0 } },
      { id: 'late', number: 3, timestamp: '2026-06-16T08:00:02Z', type: 'tool_result', action: 'tool.completed', prompt_id: 'one', tool: { name: 'Read', path: 'old.go' } },
      { id: 'current', number: 4, timestamp: '2026-06-16T08:00:03Z', type: 'command', action: 'command.executed', command: { command: 'echo current', exit_code: 0 } },
    ];
    data.trace.summary.event_count = data.trace.events.length;
    await route.fulfill({ response, json: data });
  });
  await page.goto('/session.html?id=rich&lens=prompts');
  const turns = page.frameLocator('iframe.lens-frame').locator('.turn');
  await expect(turns.nth(0)).toContainText('Read old.go');
  await expect(turns.nth(0)).not.toContainText('echo current');
  await expect(turns.nth(1)).toContainText('start second');
  await expect(turns.nth(1)).toContainText('echo current');
});

test('prompts: approvals never become commands, tools, MCP calls, or failures', async ({ page }) => {
  await page.route('**/api/lens-data?*', async (route) => {
    const response = await route.fetch();
    const data = await response.json();
    data.trace.events = [
      { id: 'u', number: 1, timestamp: '2026-06-16T08:00:00Z', type: 'user_message', action: 'prompt.submitted', prompt_id: 'p', content: { included: true, text: 'approve?' } },
      { id: 'a', number: 2, timestamp: '2026-06-16T08:00:01Z', type: 'approval', category: 'approval', action: 'approval.denied', prompt_id: 'p', tool: { name: 'mcp__github__create_issue', command: 'rm a.go' }, command: { command: 'rm a.go', exit_code: 1 }, mcp: { server: 'github', tool: 'create_issue' }, error: { type: 'denied' } },
    ];
    data.trace.summary.event_count = data.trace.events.length;
    await route.fulfill({ response, json: data });
  });
  await page.goto('/session.html?id=rich&lens=prompts');
  const turn = page.frameLocator('iframe.lens-frame').locator('.turn');
  await expect(turn.locator('.section')).toHaveCount(0);
  await expect(turn).toContainText('No recorded actions in this turn.');
});

test('prompts: shell calls stay out of Tools whether the command arrives first or last', async ({ page }) => {
  await page.route('**/api/lens-data?*', async (route) => {
    const response = await route.fetch();
    const data = await response.json();
    data.trace.events = [
      { id: 'u', number: 1, timestamp: '2026-06-16T08:00:00Z', type: 'user_message', action: 'prompt.submitted', prompt_id: 'p', content: { included: true, text: 'shells' } },
      { id: 'a1', number: 2, timestamp: '2026-06-16T08:00:01Z', type: 'tool_call', action: 'tool.invoked', prompt_id: 'p', tool_call_id: 'a', tool: { name: 'Bash' } },
      { id: 'a2', number: 3, timestamp: '2026-06-16T08:00:02Z', type: 'command', action: 'command.executed', prompt_id: 'p', tool_call_id: 'a', command: { command: 'echo a', exit_code: 0 } },
      { id: 'b1', number: 4, timestamp: '2026-06-16T08:00:03Z', type: 'command', action: 'command.executed', prompt_id: 'p', tool_call_id: 'b', command: { command: 'echo b', exit_code: 0 } },
      { id: 'b2', number: 5, timestamp: '2026-06-16T08:00:04Z', type: 'tool_result', action: 'tool.completed', prompt_id: 'p', tool_call_id: 'b', tool: { name: 'Bash' } },
    ];
    data.trace.summary.event_count = data.trace.events.length;
    await route.fulfill({ response, json: data });
  });
  await page.goto('/session.html?id=rich&lens=prompts');
  const frame = page.frameLocator('iframe.lens-frame');
  await expect(frame.locator('.section', { hasText: 'Commands' }).locator('li')).toHaveCount(2);
  await expect(frame.locator('.section', { hasText: 'Tools' })).toHaveCount(0);
});

test('prompts: a no-ID timestamp twin joins an identified command failure', async ({ page }) => {
  await page.route('**/api/lens-data?*', async (route) => {
    const response = await route.fetch();
    const data = await response.json();
    data.trace.events = [
      { id: 'u', number: 1, timestamp: '2026-06-16T08:00:00Z', type: 'user_message', action: 'prompt.submitted', content: { included: true, text: 'run it' } },
      { id: 'hook', number: 2, timestamp: '2026-06-16T08:00:01Z', type: 'command', action: 'command.executed', tool_call_id: 'shell-1', command: { command: 'go test ./...', exit_code: 1 }, error: { type: 'tool_execution_failed' } },
      { id: 'otlp', number: 3, timestamp: '2026-06-16T08:00:01Z', type: 'command', action: 'command.executed', command: { command: 'go test ./...', exit_code: 1 }, error: { type: 'tool_execution_failed' } },
    ];
    data.trace.summary.event_count = data.trace.events.length;
    await route.fulfill({ response, json: data });
  });
  await page.goto('/session.html?id=rich&lens=prompts');
  const frame = page.frameLocator('iframe.lens-frame');
  await expect(frame.locator('.section', { hasText: 'Commands' }).locator('li')).toHaveCount(1);
  await expect(frame.locator('.section', { hasText: 'Failures' }).locator('li')).toHaveCount(1);
});

test('prompts: an Antigravity command result joins its earlier ID-less call', async ({ page }) => {
  await page.route('**/api/lens-data?*', async (route) => {
    const response = await route.fetch();
    const data = await response.json();
    const args = { CommandLine: 'go test ./...', Cwd: '/work' };
    data.trace.events = [
      { id: 'u', number: 1, timestamp: '2026-06-16T08:00:00Z', type: 'user_message', action: 'prompt.submitted', prompt_id: 'p', content: { included: true, text: 'run tests' } },
      { id: 'call', number: 2, timestamp: '2026-06-16T08:00:01Z', type: 'tool_call', action: 'tool.invoked', prompt_id: 'p', tool: { name: 'run_command', command: 'go test ./...', arguments: args }, command: { command: 'go test ./...' } },
      { id: 'result', number: 3, timestamp: '2026-06-16T08:00:04Z', type: 'command', action: 'command.executed', prompt_id: 'p', tool: { name: 'run_command', command: 'go test ./...', arguments: args }, command: { command: 'go test ./...', exit_code: 1 } },
      { id: 'result-twin', number: 4, timestamp: '2026-06-16T08:00:04Z', type: 'command', action: 'command.executed', prompt_id: 'p', tool: { name: 'run_command', command: 'go test ./...', arguments: args }, command: { command: 'go test ./...', exit_code: 1 } },
    ];
    data.trace.summary.event_count = data.trace.events.length;
    await route.fulfill({ response, json: data });
  });
  await page.goto('/session.html?id=rich&lens=prompts');
  const frame = page.frameLocator('iframe.lens-frame');
  const commands = frame.locator('.section', { hasText: 'Commands' }).locator('li');
  await expect(frame.locator('.counts')).toContainText('1 command');
  await expect(frame.locator('.counts')).not.toContainText('2 commands');
  await expect(commands).toHaveCount(1);
  await expect(commands).toContainText('go test ./... (exit 1)');
});

test('prompts: ID-less results consume queued calls before timestamp twins', async ({ page }) => {
  await page.route('**/api/lens-data?*', async (route) => {
    const response = await route.fetch();
    const data = await response.json();
    const command = 'go test ./...';
    data.trace.events = [
      { id: 'u', number: 1, timestamp: '2026-06-16T08:00:00Z', type: 'user_message', action: 'prompt.submitted', prompt_id: 'p', content: { included: true, text: 'run three times' } },
      { id: 'call-1', number: 2, timestamp: '2026-06-16T08:00:00Z', type: 'tool_call', action: 'tool.invoked', prompt_id: 'p', tool: { name: 'run_command', command }, command: { command } },
      { id: 'result-1', number: 3, timestamp: '2026-06-16T08:00:01Z', type: 'command', action: 'command.executed', prompt_id: 'p', tool: { name: 'run_command', command }, command: { command, exit_code: 0 } },
      { id: 'call-2', number: 4, timestamp: '2026-06-16T08:00:01Z', type: 'tool_call', action: 'tool.invoked', prompt_id: 'p', tool: { name: 'run_command', command }, command: { command } },
      { id: 'result-2', number: 5, timestamp: '2026-06-16T08:00:01Z', type: 'command', action: 'command.executed', prompt_id: 'p', tool: { name: 'run_command', command }, command: { command, exit_code: 2 }, error: { type: 'tool_execution_failed' } },
      { id: 'call-3', number: 6, timestamp: '2026-06-16T08:00:05Z', type: 'tool_call', action: 'tool.invoked', prompt_id: 'p', tool: { name: 'run_command', command }, command: { command } },
      { id: 'result-3', number: 7, timestamp: '2026-06-16T08:00:06Z', type: 'command', action: 'command.executed', prompt_id: 'p', tool: { name: 'run_command', command }, command: { command, exit_code: 0 } },
    ];
    data.trace.summary.event_count = data.trace.events.length;
    await route.fulfill({ response, json: data });
  });
  await page.goto('/session.html?id=rich&lens=prompts');
  const frame = page.frameLocator('iframe.lens-frame');
  await expect(frame.locator('.section', { hasText: 'Commands' }).locator('li')).toHaveText([
    '#2 go test ./... (exit 0)',
    '#4 go test ./... (exit 2)',
    '#6 go test ./... (exit 0)',
  ]);
  await expect(frame.locator('.section', { hasText: 'Failures' }).locator('li')).toHaveCount(1);
});

test('prompts: an Antigravity file-tool result joins its earlier ID-less call', async ({ page }) => {
  await page.route('**/api/lens-data?*', async (route) => {
    const response = await route.fetch();
    const data = await response.json();
    const args = { AbsolutePath: '/work/a.go' };
    data.trace.events = [
      { id: 'u', number: 1, timestamp: '2026-06-16T08:00:00Z', type: 'user_message', action: 'prompt.submitted', prompt_id: 'p', content: { included: true, text: 'read file' } },
      { id: 'call', number: 2, timestamp: '2026-06-16T08:00:01Z', type: 'tool_call', action: 'tool.invoked', prompt_id: 'p', tool: { name: 'view_file', path: '/work/a.go', arguments: args }, file: { path: '/work/a.go', operation: 'read' } },
      { id: 'result', number: 3, timestamp: '2026-06-16T08:00:04Z', type: 'file', action: 'file.read', prompt_id: 'p', tool: { name: 'view_file', path: '/work/a.go', arguments: args }, file: { path: '/work/a.go', operation: 'read' } },
    ];
    data.trace.summary.event_count = data.trace.events.length;
    await route.fulfill({ response, json: data });
  });
  await page.goto('/session.html?id=rich&lens=prompts');
  const frame = page.frameLocator('iframe.lens-frame');
  const tools = frame.locator('.section', { hasText: 'Tools' }).locator('li');
  await expect(frame.locator('.counts')).toContainText('1 tool');
  await expect(tools).toHaveCount(1);
  await expect(tools).toContainText('view_file /work/a.go');
});

test('prompts: an Antigravity MCP result replaces its ID-less tool pre-call', async ({ page }) => {
  await page.route('**/api/lens-data?*', async (route) => {
    const response = await route.fetch();
    const data = await response.json();
    const args = { owner: 'asymptote-labs', repo: 'agent-beacon' };
    data.trace.events = [
      { id: 'u', number: 1, timestamp: '2026-06-16T08:00:00Z', type: 'user_message', action: 'prompt.submitted', prompt_id: 'p', content: { included: true, text: 'list issues' } },
      { id: 'call', number: 2, timestamp: '2026-06-16T08:00:01Z', type: 'tool_call', action: 'tool.invoked', prompt_id: 'p', tool: { name: 'mcp_github_list_issues', arguments: args } },
      { id: 'result', number: 3, timestamp: '2026-06-16T08:00:04Z', type: 'mcp', action: 'mcp.tool_invoked', prompt_id: 'p', tool: { name: 'mcp_github_list_issues', arguments: args }, mcp: { tool: 'mcp_github_list_issues' } },
    ];
    data.trace.summary.event_count = data.trace.events.length;
    await route.fulfill({ response, json: data });
  });
  await page.goto('/session.html?id=rich&lens=prompts');
  const frame = page.frameLocator('iframe.lens-frame');
  await expect(frame.locator('.counts')).toContainText('1 MCP call');
  await expect(frame.locator('.section', { hasText: 'MCP calls' }).locator('li')).toHaveCount(1);
  await expect(frame.locator('.section', { hasText: 'Tools' })).toHaveCount(0);
});

test('prompts: later user messages with the same prompt ID render as follow-ups', async ({ page }) => {
  await page.route('**/api/lens-data?*', async (route) => {
    const response = await route.fetch();
    const data = await response.json();
    data.trace.events = [
      { id: 'u1', number: 1, timestamp: '2026-06-16T08:00:00Z', type: 'user_message', action: 'prompt.submitted', prompt_id: 'p', content: { included: true, text: 'initial' } },
      { id: 'u2', number: 2, timestamp: '2026-06-16T08:00:01Z', type: 'user_message', action: 'prompt.submitted', prompt_id: 'p', content: { included: true, text: 'steering' } },
    ];
    data.trace.summary.event_count = data.trace.events.length;
    await route.fulfill({ response, json: data });
  });
  await page.goto('/session.html?id=rich&lens=prompts');
  const turn = page.frameLocator('iframe.lens-frame').locator('.turn');
  await expect(turn.locator('pre')).toHaveText(['initial', 'steering']);
  await expect(turn).toContainText('Follow-up');
});

test('prompts: pre-call and failed edits are not reported as file changes', async ({ page }) => {
  await page.route('**/api/lens-data?*', async (route) => {
    const response = await route.fetch();
    const data = await response.json();
    data.trace.events = [
      { id: 'u', number: 1, timestamp: '2026-06-16T08:00:00Z', type: 'user_message', action: 'prompt.submitted', prompt_id: 'p', content: { included: true, text: 'edit' } },
      { id: 'pre', number: 2, timestamp: '2026-06-16T08:00:01Z', type: 'tool_call', action: 'tool.invoked', prompt_id: 'p', file: { path: 'never.go', operation: 'edit' }, tool: { name: 'Edit' } },
      { id: 'fail', number: 3, timestamp: '2026-06-16T08:00:02Z', type: 'file', action: 'tool.failed', prompt_id: 'p', file: { path: 'failed.go', operation: 'edit' }, error: { type: 'tool_execution_failed' } },
      { id: 'ok', number: 4, timestamp: '2026-06-16T08:00:03Z', type: 'file', action: 'file.modified', prompt_id: 'p', file: { path: 'changed.go', operation: 'edit', written: true } },
    ];
    data.trace.summary.event_count = data.trace.events.length;
    await route.fulfill({ response, json: data });
  });
  await page.goto('/session.html?id=rich&lens=prompts');
  const files = page.frameLocator('iframe.lens-frame').locator('.section', { hasText: 'Files' });
  await expect(files.locator('li')).toHaveText(['edited changed.go']);
});

test('prompts: any MCP object is a signal and labels fall back to method or resource', async ({ page }) => {
  await page.route('**/api/lens-data?*', async (route) => {
    const response = await route.fetch();
    const data = await response.json();
    data.trace.events = [
      { id: 'u', number: 1, timestamp: '2026-06-16T08:00:00Z', type: 'user_message', action: 'prompt.submitted', prompt_id: 'p', content: { included: true, text: 'mcp' } },
      { id: 'object', number: 2, timestamp: '2026-06-16T08:00:01Z', type: 'tool_result', action: 'tool.completed', prompt_id: 'p', mcp: { method: 'object-method', resource_uri: 'object-resource' } },
      { id: 'method', number: 3, timestamp: '2026-06-16T08:00:02Z', type: 'mcp', action: 'mcp.tool_invoked', prompt_id: 'p', mcp: { method: 'resources/read' } },
      { id: 'resource', number: 4, timestamp: '2026-06-16T08:00:03Z', type: 'mcp', action: 'mcp.tool_invoked', prompt_id: 'p', mcp: { resource_uri: 'file:///safe' } },
    ];
    data.trace.summary.event_count = data.trace.events.length;
    await route.fulfill({ response, json: data });
  });
  await page.goto('/session.html?id=rich&lens=prompts');
  const calls = page.frameLocator('iframe.lens-frame').locator('.section', { hasText: 'MCP calls' }).locator('li');
  await expect(calls).toHaveCount(3);
  await expect(calls.nth(0)).toContainText('(server not reported) / object-method');
  await expect(calls.nth(1)).toContainText('(server not reported) / resources/read');
  await expect(calls.nth(2)).toContainText('(server not reported) / file:///safe');
});

test('prompts: retained empty text stays empty and runtime truncation is disclosed', async ({ page }) => {
  await page.route('**/api/lens-data?*', async (route) => {
    const response = await route.fetch();
    const data = await response.json();
    data.trace.events = [
      { id: 'u1', number: 1, timestamp: '2026-06-16T08:00:00Z', type: 'user_message', action: 'prompt.submitted', prompt_id: 'p', content: { included: true } },
      { id: 'u2', number: 2, timestamp: '2026-06-16T08:00:01Z', type: 'user_message', action: 'prompt.submitted', prompt_id: 'p', content: { included: true, text: 'partial', truncated: true } },
    ];
    data.trace.summary.event_count = data.trace.events.length;
    await route.fulfill({ response, json: data });
  });
  await page.goto('/session.html?id=rich&lens=prompts');
  const turn = page.frameLocator('iframe.lens-frame').locator('.turn');
  await expect(turn.locator('pre')).toHaveCount(2);
  await expect(turn).not.toContainText('prompt text not retained');
  await expect(turn).toContainText('Prompt text was shortened in the runtime log.');
});
