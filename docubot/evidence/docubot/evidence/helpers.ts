// Page helpers for the evidence chapter: the parts no docubot driver method covers yet.
import type { Page } from '@playwright/test';
import { pollUntil, reloadAppRoot, waitForAngular } from 'docubot';

/** A full page load, returned once the app has started (on a busy box that takes minutes). */
export async function freshApp(page: Page): Promise<void> {
  await reloadAppRoot(page);
  await page.locator('body.state-wait, body.app-loader-body').first().waitFor({ state: 'detached', timeout: 180_000 });
  await page.locator('[title="Playbook Logs"], [title="Click to see Executed Playbook Logs"]').first().waitFor({ state: 'visible', timeout: 90_000 });
  await waitForAngular(page);
}

/** Do `fn` with the record view's zero-size value inputs marked hidden: they paint nothing, and the picture check reads them as
 * text without contrast. */
export async function withoutZeroSizeInputs(page: Page, fn: () => Promise<void>): Promise<void> {
  await page.evaluate(() => document.querySelectorAll<HTMLInputElement>('input[type="text"]:not([aria-hidden])').forEach((el) => {
    const r = el.getBoundingClientRect();
    if (!r.width && !r.height) { el.setAttribute('aria-hidden', 'true'); el.dataset.evidenceZero = '1'; }
  }));
  try { await fn(); } finally {
    await page.evaluate(() => document.querySelectorAll('input[data-evidence-zero]').forEach((el) => { el.removeAttribute('aria-hidden'); el.removeAttribute('data-evidence-zero'); })).catch(() => undefined);
  }
}

