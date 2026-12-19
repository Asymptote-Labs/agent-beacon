import { expect, test } from '@playwright/test';

const reply = 'the retained answer';
const thought = 'hidden thought';

type Part = { type: string; content: string };
type Message = { role?: string; parts: Part[] };

function assistant(parts: Part[]): Message[] {
  return [{ role: 'assistant', parts }];
}

function record(id: string, action: string, kind: string, messages: Message[]) {
  return {
    id,
    kind,
    event: {
      timestamp: '2026-12-12T15:38:29Z',
      severity: 'info',
      message: action === 'agent.reasoning' ? 'Agent reasoning captured' : 'Agent response captured',
      event: { id, action, category: 'agent' },
      gen_ai: { output: { messages } },
    },
  };
}

test('a reply that also carries reasoning shows the reply', async ({ page }) => {
  const events = [
    record('both', 'agent.message', 'agent_message', assistant([
      { type: 'text', content: reply },
      { type: 'reasoning', content: thought },
    ])),
    record('alias', 'agent.response', 'agent_message', assistant([
      { type: 'text', content: reply },
      { type: 'reasoning', content: thought },
    ])),
    record('assistant', 'assistant.message', 'agent_message', assistant([
      { type: 'text', content: reply },
      { type: 'reasoning', content: thought },
    ])),
    record('thought', 'agent.reasoning', 'agent_reasoning', assistant([
      { type: 'text', content: reply },
      { type: 'reasoning', content: thought },
    ])),
    record('kind-wins', 'agent.message', 'agent_reasoning', assistant([
      { type: 'text', content: reply },
      { type: 'reasoning', content: thought },
    ])),
    record('blank', 'agent.message', 'agent_message', assistant([
      { type: 'text', content: '\n\n' },
      { type: 'reasoning', content: thought },
    ])),
    record('tool-role', 'agent.message', 'agent_message', [
      { role: 'tool', parts: [{ type: 'text', content: 'tool output' }] },
      { role: 'assistant', parts: [{ type: 'reasoning', content: thought }] },
    ]),
    record('tool-thought', 'agent.reasoning', 'agent_reasoning', [
      { role: 'tool', parts: [{ type: 'reasoning', content: 'tool thought' }] },
    ]),
    record('no-role', 'agent.message', 'agent_message', [
      { parts: [{ type: 'text', content: reply }, { type: 'reasoning', content: thought }] },
    ]),
  ];
  await page.route('**/api/status', (route) => route.fulfill({ json: {} }));
  await page.route('**/api/lenses', (route) => route.fulfill({ json: { lenses: [] } }));
  await page.route('**/api/session?*', (route) => route.fulfill({
    json: { session: { id: 's1', event_count: events.length }, events },
  }));

  await page.goto('/session.html?id=s1');
  await expect(page.locator('#session-detail-view')).toBeVisible();
  const value = (id: string) => page.locator(`tr:has(.session-event-id[title="${id}"]) .session-event-value`);
  await expect(value('both')).toContainText(reply);
  await expect(value('both')).not.toContainText(thought);
  await expect(value('both').getByRole('button', { name: 'View full response' })).toBeVisible();
  await value('both').getByRole('button', { name: 'View full response' }).click();
  await expect(page.locator('#session-value-dialog-title')).toHaveText('Full response');
  await expect(page.locator('#session-value-dialog-content')).toContainText(reply);
  await expect(page.locator('#session-value-dialog-content')).not.toContainText(thought);
  await expect(value('alias')).toContainText(reply);
  await expect(value('alias').getByRole('button', { name: 'View full response' })).toBeVisible();
  await expect(value('assistant')).toContainText(reply);
  await expect(value('assistant')).not.toContainText(thought);
  await expect(value('assistant').getByRole('button', { name: 'View full response' })).toBeVisible();
  await expect(value('thought')).toContainText(thought);
  await expect(value('thought').getByRole('button', { name: 'View full reasoning' })).toBeVisible();
  await expect(value('kind-wins')).toContainText(thought);
  await expect(value('kind-wins').getByRole('button', { name: 'View full reasoning' })).toBeVisible();
  await expect(value('blank')).toContainText(thought);
  await expect(value('blank').getByRole('button', { name: 'View full reasoning' })).toBeVisible();
  await expect(value('tool-role')).toContainText(thought);
  await expect(value('tool-role')).not.toContainText('tool output');
  await expect(value('tool-role').getByRole('button', { name: 'View full reasoning' })).toBeVisible();
  await expect(value('tool-thought')).toContainText('Agent reasoning captured');
  await expect(value('tool-thought')).not.toContainText('tool thought');
  await expect(value('tool-thought').getByRole('button', { name: 'View full value' })).toBeVisible();
  await expect(value('no-role')).toContainText(reply);
  await expect(value('no-role')).not.toContainText(thought);
  await expect(value('no-role').getByRole('button', { name: 'View full response' })).toBeVisible();
});
