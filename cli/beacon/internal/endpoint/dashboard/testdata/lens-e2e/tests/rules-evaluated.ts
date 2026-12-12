import { expect } from '@playwright/test';
import type { Page } from '@playwright/test';

// A lens says how many rules the scan evaluated, from the findings the server sends it (lens-data's
// findings.rules_evaluated). The tests check the sentence against that number, formatted as the
// page formats numbers, not against the size of the rule corpus, which grows with every rule.
export async function shownRulesEvaluated(page: Page, evaluated: unknown): Promise<string> {
  expect(typeof evaluated === 'number' && evaluated > 0, `rules_evaluated ${evaluated}, want the rules the scan ran`).toBe(true);
  return page.evaluate((n) => new Intl.NumberFormat().format(n), evaluated as number);
}
