import { expect, test } from '@playwright/test';
import type { Page } from '@playwright/test';
import { shownRulesEvaluated } from './rules-evaluated';

// A scan that failed a rule on some event, skipped a rule needing a newer Beacon, or left out a store
// rule that does not load did not judge everything. Every surface that shows findings says so, and
// why for each, rather than calling the trace clean.

// Serve the real lens data with no matches and an incomplete scan, which the fixture log cannot
// produce: a rule fails only on a command line past its cost limit. The result is the number of
// rules the real scan evaluated, as the page shows it, once the lens has its data.
async function incompleteScan(page: Page): Promise<() => Promise<string>> {
  let evaluated: unknown;
  await page.route('**/api/lens-data?*', async (route) => {
    const response = await route.fetch();
    const data = await response.json();
    evaluated = data.findings.rules_evaluated;
    data.findings.items = [];
    data.findings.failed = ['credential-file-read'];
    data.findings.skipped = ['rule "future-rule" requires threat-rules/v99.0 (future.rule.yaml)'];
    data.findings.invalid = [INVALID];
    await route.fulfill({ response, json: data });
  });
  return () => shownRulesEvaluated(page, evaluated);
}

const INVALID = '/store/broken.rule.yaml: match: undeclared reference to \'e.no_such_field\'';

test('security review: an incomplete scan is not "No rule matched"', async ({ page }) => {
  const rulesEvaluated = await incompleteScan(page);
  await page.goto('/session.html?id=risky&lens=security-review');
  const frame = page.frameLocator('iframe.lens-frame');
  await expect(frame.locator('#root')).toBeVisible({ timeout: 15_000 });
  await expect(frame.locator('#root > p').first()).toHaveText(`No findings across ${await rulesEvaluated()} rules evaluated.`);
  await expect(frame.locator('#root')).toContainText('The scan is incomplete: credential-file-read could not be evaluated on some events');
  await expect(frame.locator('#root')).toContainText('1 rule was skipped because it needs a newer Beacon.');
  await expect(frame.locator('#root')).toContainText(`1 rule file in the rules store does not load and was left out: ${INVALID}`);
  await expect(frame.locator('#root')).not.toContainText('No rule matched');
});

test('activity: an incomplete scan is not "No rule matched"', async ({ page }) => {
  const rulesEvaluated = await incompleteScan(page);
  await page.goto('/session.html?id=risky&lens=activity');
  const frame = page.frameLocator('iframe.lens-frame');
  await expect(frame.locator('#root')).toBeVisible({ timeout: 15_000 });
  await expect(frame.locator('#root')).toContainText(`No findings (${await rulesEvaluated()} rules evaluated).`);
  await expect(frame.locator('#root')).toContainText('The scan is incomplete: credential-file-read could not be evaluated on some events');
  await expect(frame.locator('#root')).toContainText('1 rule was skipped because it needs a newer Beacon.');
  await expect(frame.locator('#root')).toContainText(`1 rule file in the rules store does not load and was left out: ${INVALID}`);
  await expect(frame.locator('#root')).not.toContainText('No rule matched');
});

test('findings page: failed, skipped and invalid rules are each named for what they are', async ({ page }) => {
  await page.route('**/api/findings*', (route) => route.fulfill({ json: {
    findings: [], scanned: 3, count: 0,
    failed: [{ rule_id: 'credential-file-read', events: 2, first_event_id: 'e1', error: 'cost limit exceeded' }],
    skipped: ['rule "future-rule" requires threat-rules/v99.0 (future.rule.yaml)'],
    invalid: [INVALID],
  } }));
  await page.route('**/api/detections', (route) => route.fulfill({ json: { rules: [], count: 0 } }));
  await page.route('**/api/events?*', (route) => route.fulfill({ json: { events: [], count: 0 } }));
  await page.goto('/findings.html');
  const notice = page.locator('#findings-notice');
  await expect(notice).toBeVisible();
  await expect(notice).toContainText('The scan is incomplete.');
  await expect(notice).toContainText('credential-file-read on 2 events (first e1): cost limit exceeded');
  await expect(notice).toContainText('A rule was skipped because it needs a newer Beacon: rule "future-rule" requires threat-rules/v99.0 (future.rule.yaml).');
  await expect(notice).toContainText(`A rule file in the store does not load and was left out; fix it with \`beacon rules add --force\` or remove it with \`beacon rules remove\`: ${INVALID}.`);
});
