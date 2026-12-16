import { expect, test } from '@playwright/test';

const reply = 'The reply is already on the event.';
const thought = 'Consider the cache first.';

function record(id: string, event: object) {
  return { id, event: { ...event, event: { id, ...(event as { event?: object }).event } } };
}

test('an agent response row shows the reply, not its label', async ({ page }) => {
  const events = [
    record('reply', {
      timestamp: '2026-12-12T15:38:29Z',
      severity: 'info',
      message: 'Agent response captured',
      event: { action: 'agent.message', category: 'agent' },
      gen_ai: { output: { messages: [{ role: 'assistant', parts: [{ type: 'text', content: reply }] }] } },
    }),
    record('encoded', {
      timestamp: '2026-12-12T15:38:30Z',
      severity: 'info',
      message: 'Agent response captured',
      event: { action: 'agent.message', category: 'agent' },
      gen_ai: { output: { messages: JSON.stringify([{ role: 'assistant', parts: [{ type: 'text', content: 'From the stored JSON.' }] }]) } },
    }),
    record('thought', {
      timestamp: '2026-12-12T15:38:31Z',
      severity: 'info',
      message: 'Agent reasoning captured',
      event: { action: 'agent.reasoning', category: 'agent' },
      gen_ai: { output: { messages: [{ role: 'assistant', parts: [{ type: 'reasoning', content: thought }] }] } },
    }),
    record('done', {
      timestamp: '2026-12-12T15:38:32Z',
      severity: 'info',
      message: 'Agent response completed',
      event: { action: 'tool.completed', category: 'tool' },
    }),
    record('command', {
      timestamp: '2026-12-12T15:38:33Z',
      severity: 'info',
      message: 'Command executed',
      event: { action: 'command.executed', category: 'command' },
      command: { command: 'go test ./...' },
      gen_ai: { output: { messages: [{ role: 'assistant', parts: [{ type: 'text', content: reply }] }] } },
    }),
    record('tool', {
      timestamp: '2026-12-12T15:38:34Z',
      severity: 'info',
      message: 'Tool completed',
      event: { action: 'tool.completed', category: 'tool' },
      tool: { name: 'Shell' },
      gen_ai: { output: { messages: [{ role: 'assistant', parts: [{ type: 'text', content: reply }] }] } },
    }),
  ];
  await page.route('**/api/status', (route) => route.fulfill({ json: {} }));
  await page.route('**/api/lenses', (route) => route.fulfill({ json: { lenses: [] } }));
  await page.route('**/api/session?*', (route) => route.fulfill({
    json: { session: { id: 's1', event_count: events.length }, events },
  }));

  await page.goto('/session.html?id=s1');
  await expect(page.locator('#session-detail-view')).toBeVisible();
  const value = (id: string) => page.locator(`tr:has(.session-event-id[title="${id}"]) .session-event-value`);
  await expect(value('reply')).toContainText(reply);
  await expect(value('reply')).not.toContainText('Agent response captured');
  await expect(value('encoded')).toContainText('From the stored JSON.');
  await expect(value('thought')).toContainText(thought);
  await expect(value('done')).toContainText('Agent response completed');
  await expect(value('command')).toContainText('go test ./...');
  await expect(value('command')).not.toContainText(reply);
  await expect(value('command').getByRole('button', { name: 'View full command' })).toBeVisible();
  await expect(value('tool')).toContainText('Shell');
  await expect(value('tool')).not.toContainText(reply);
  await expect(value('tool').getByRole('button', { name: 'View full value' })).toBeVisible();

  await value('reply').getByRole('button', { name: 'View full response' }).click();
  await expect(page.locator('#session-value-dialog-content')).toHaveText(reply);
});
