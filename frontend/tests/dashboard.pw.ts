import { test, expect } from '@playwright/test';
import path from 'node:path';

const shot = (name: string) => path.resolve(process.cwd(), '../docs/screenshots', `${name}.png`);

test('all dashboard areas and main controls work', async ({ page }) => {
  const errors: string[] = [];
  page.on('pageerror', error => errors.push(error.message));
  page.on('console', message => { if (message.type() === 'error') errors.push(message.text()); });
  page.on('response', response => { if (response.url().includes('/api/') && response.status() >= 400) errors.push(`${response.status()} ${response.url()}`); });
  await page.goto('/');
  await expect(page.getByRole('heading', { name: 'Security overview' })).toBeVisible();
  await expect(page.locator('.domain-row').first()).toBeVisible();
  await page.screenshot({ path: shot('overview'), fullPage: true });
  await page.getByRole('button', { name: /Search anything/ }).click();
  await page.getByPlaceholder('Jump to a page...').fill('Workflow');
  await page.getByRole('button', { name: 'Workflow Visualizer' }).last().click();
  await expect(page.getByRole('heading', { name: 'Workflow visualizer' })).toBeVisible();
  await page.getByRole('button', { name: 'Overview' }).click();
  await page.getByRole('button', { name: 'Try safe demo' }).click();
  await expect(page.getByRole('heading', { name: 'File analysis result' })).toBeVisible();
  await expect(page.locator('.demo-modal .demo-summary b')).toHaveText('Blocked');
  await page.getByRole('button', { name: 'Got it' }).click();

  await page.getByRole('button', { name: 'Logs Explorer' }).click();
  await expect(page.getByRole('heading', { name: 'Download logs' })).toBeVisible();
  await expect(page.locator('tbody tr').first()).toBeVisible();
  await page.screenshot({ path: shot('logs-explorer'), fullPage: true });
  await page.getByPlaceholder('Search file, domain, department...').fill('invoice');
  await expect(page.locator('.result-count')).toContainText('records');
  await page.getByRole('button', { name: /Columns/ }).click();
  await expect(page.locator('.columns-menu')).toBeVisible();
  await page.locator('.columns-menu input').nth(2).uncheck();
  await expect(page.locator('th', { hasText: 'DEPARTMENT' })).toHaveCount(0);
  await page.keyboard.press('Escape');
  const csv = page.waitForEvent('download');
  await page.getByRole('button', { name: 'Export CSV' }).click();
  expect((await csv).suggestedFilename()).toBe('fileguard-logs.csv');
  if (await page.getByText(/Page 1 \/\s*\d+/).count()) {
    await page.locator('.pager button:last-child').click();
    await expect(page.locator('.pager')).toContainText('Page 2 /');
  }
  await page.locator('tbody tr').first().click();
  await expect(page.getByRole('heading', { name: 'File investigation' })).toBeVisible();
  await page.keyboard.press('Escape');

  await page.getByRole('button', { name: 'Quarantine Queue' }).click();
  await expect(page.getByRole('heading', { name: 'Quarantine queue' })).toBeVisible();
  await page.screenshot({ path: shot('quarantine'), fullPage: true });
  await page.locator('.table-toolbar select').selectOption('High');
  await expect(page.locator('.quarantine-item').first()).toBeVisible();
  await page.locator('.table-toolbar select').selectOption('All');
  if (await page.getByRole('button', { name: 'Load 30 more' }).count()) {
    await page.getByRole('button', { name: 'Load 30 more' }).click();
    await expect(page.locator('.quarantine-item')).toHaveCount(60);
  }
  if (await page.getByRole('button', { name: 'Approve' }).count()) {
    await page.getByRole('button', { name: 'Approve' }).first().click();
    await expect(page.getByRole('heading', { name: 'Confirm approve' })).toBeVisible();
    await page.getByRole('button', { name: 'Confirm approve' }).click();
    await expect(page.getByText(/approved · audit event recorded/)).toBeVisible();
  }

  await page.getByRole('button', { name: 'Workflow Visualizer' }).click();
  await expect(page.getByRole('heading', { name: 'Workflow visualizer' })).toBeVisible();
  await page.getByRole('button', { name: 'Run sample' }).click();
  await expect(page.getByText(/Final decision · Blocked/)).toBeVisible({ timeout: 10000 });
  await page.screenshot({ path: shot('workflow'), fullPage: true });

  await page.getByRole('button', { name: 'Rule Tuner' }).click();
  await expect(page.getByRole('heading', { name: 'Risk rule tuner' })).toBeVisible();
  await page.locator('input[type=range]').first().focus();
  await page.keyboard.press('ArrowRight');
  await page.getByRole('button', { name: 'Compare policies' }).click();
  await expect(page.getByText(/Precision · tuned \/ base/)).toBeVisible({ timeout: 30000 });
  await page.getByRole('button', { name: 'Save policy' }).click();
  await expect(page.getByText('Policy saved for this API session')).toBeVisible();
  await page.getByRole('button', { name: 'Reset' }).click();
  await page.getByRole('button', { name: 'Save policy' }).click();
  await expect(page.getByText('Policy saved for this API session')).toBeVisible();
  await page.getByRole('button', { name: 'Compare policies' }).click();
  await expect(page.getByText(/Precision · tuned \/ base/)).toBeVisible({ timeout: 30000 });
  await expect(page.locator('.toast')).toBeHidden({ timeout: 5000 });
  await page.screenshot({ path: shot('rule-tuner'), fullPage: true });

  await page.getByRole('button', { name: 'Reports & Insights' }).click();
  await expect(page.getByRole('heading', { name: 'Reports & insights' })).toBeVisible();
  await expect(page.locator('.dept-row').first()).toBeVisible();
  await expect(page.locator('.toast')).toBeHidden({ timeout: 5000 });
  await page.screenshot({ path: shot('reports-insights'), fullPage: true });
  const report = page.waitForEvent('download');
  await page.getByRole('button', { name: 'Download report' }).click();
  expect((await report).suggestedFilename()).toBe('fileguard-report.md');
  expect(errors).toEqual([]);
});

test('mobile navigation and responsive page render', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 });
  await page.goto('/');
  await expect(page.getByRole('heading', { name: 'Security overview' })).toBeVisible();
  await expect(page.locator('.domain-row').first()).toBeVisible();
  await page.screenshot({ path: shot('mobile-overview'), fullPage: true });
  await page.getByRole('button', { name: 'Logs Explorer' }).click();
  await expect(page.getByRole('heading', { name: 'Download logs' })).toBeVisible();
  await expect(page.locator('tbody tr').first()).toBeVisible();
  const dimensions = await page.evaluate(() => ({ viewport: document.documentElement.clientWidth, content: document.querySelector('.content')!.scrollWidth }));
  expect(dimensions.content).toBeLessThanOrEqual(dimensions.viewport);
});
