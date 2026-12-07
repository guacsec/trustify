import { randomUUID } from 'node:crypto';
import { test, expect, apiURL } from '../support';

const processingPath = '/api/v3/correlation/processing';

test('pause and resume background correlation processing', async ({ page, allowedApiErrors }, testInfo) => {
  allowedApiErrors.push(processingPath);
  let enabled = true;
  let draining = true;
  const updates: boolean[] = [];
  await page.route(`**${processingPath}`, async route => {
    if (route.request().method() === 'PUT') {
      const request = route.request().postDataJSON();
      expect(request).toEqual({ enabled: !enabled });
      updates.push(request.enabled);
      if (request.enabled && draining) {
        await route.fulfill({ status: 409 });
        return;
      }
      enabled = request.enabled;
    } else {
      expect(route.request().method()).toBe('GET');
    }
    await route.fulfill({ json: { enabled } });
  });

  await page.goto('/correlationstatus');
  const pause = page.getByRole('button', { name: 'Pause processing', exact: true });
  const resume = page.getByRole('button', { name: 'Resume processing', exact: true });
  const dialog = page.getByRole('dialog');
  await expect(page.getByText('Enabled', { exact: true })).toBeVisible();
  await pause.click();
  await dialog.getByRole('button', { name: 'Cancel', exact: true }).click();
  await expect(dialog).toHaveCount(0);
  expect(updates).toEqual([]);
  await pause.click();
  await dialog.getByRole('button', { name: 'Pause processing', exact: true }).click();
  await expect(page.getByText('Paused', { exact: true })).toBeVisible();
  await page.reload();
  await expect(page.getByText('Paused', { exact: true })).toBeVisible();
  await expect(page.getByRole('region', { name: 'Correlation summary' })).toBeVisible();
  await testInfo.attach('Correlation status with processing paused', {
    body: await page.screenshot(),
    contentType: 'image/png',
  });

  await resume.click();
  await dialog.getByRole('button', { name: 'Resume processing', exact: true }).click();
  await expect(page.getByText('Workers are still finishing in-flight work. Try resuming again shortly.')).toBeVisible();
  await expect(page.getByText('Paused', { exact: true })).toBeVisible();

  draining = false;
  await resume.click();
  await dialog.getByRole('button', { name: 'Resume processing', exact: true }).click();
  await expect(page.getByText('Enabled', { exact: true })).toBeVisible();
  await expect(page.getByText('Could not change background processing')).toHaveCount(0);
  expect(updates).toEqual([false, true, true]);
});

test('correlation status remains available without the processing endpoint', async ({ page }) => {
  await page.route(`**${processingPath}`, route => route.fulfill({ status: 404 }));
  const missing = page.waitForResponse(response => response.url().endsWith(processingPath));
  await page.goto('/correlationstatus');
  expect((await missing).status()).toBe(404);
  await expect(page.getByRole('region', { name: 'Correlation summary' })).toBeVisible();
  await expect(page.getByText('Background processing', { exact: true })).toHaveCount(0);
});

test('correlation options validate, create, update, persist, and delete', async ({ page, request, owned, seed }) => {
  const publisher = `https://${randomUUID()}.example.test`;
  await page.goto('/options');
  await page.getByRole('button', { name: 'Add option', exact: true }).click();
  const dialog = page.getByRole('dialog');
  await expect(dialog.getByRole('button', { name: 'Add', exact: true })).toBeDisabled();
  await dialog.getByRole('button', { name: 'Cancel', exact: true }).click();
  await expect(dialog).toHaveCount(0);
  await page.getByRole('button', { name: 'Add option', exact: true }).click();
  await dialog.getByPlaceholder('https://www.example.com').fill(publisher);
  await dialog.getByPlaceholder('Why the option is set, shown with the evidence').fill('e2e option');
  const created = page.waitForResponse(r => r.url().endsWith('/correlation/option') && r.request().method() === 'POST');
  await dialog.getByRole('button', { name: 'Add', exact: true }).click();
  const response = await created;
  expect(response.ok(), await response.text()).toBeTruthy();
  owned.options.push((await response.json()).id);
  const row = page.getByRole('row').filter({ hasText: publisher });
  await expect(row).toContainText('e2e option');
  const toggle = row.getByRole('checkbox', { name: 'Enabled' });
  const checked = await toggle.isChecked();
  const updated = page.waitForResponse(r => r.url().includes('/correlation/option/') && r.request().method() === 'PUT');
  await toggle.focus();
  await toggle.press('Space');
  expect((await updated).ok()).toBeTruthy();
  await page.reload();
  await expect(toggle).toBeChecked({ checked: !checked });
  await row.getByRole('button', { name: 'Delete', exact: true }).click();
  await dialog.getByRole('button', { name: 'Cancel', exact: true }).click();
  await expect(row).toBeVisible();
  await row.getByRole('button', { name: 'Delete', exact: true }).click();
  await dialog.getByRole('button', { name: 'Delete', exact: true }).click();
  await expect(row).toHaveCount(0);
});

test('provider aliases validate, edit, persist, and delete', async ({ page, owned, seed }) => {
  const provider = `e2e-${randomUUID()}`;
  await page.goto('/provideraliases');
  await page.getByRole('button', { name: 'Add provider alias', exact: true }).click();
  const dialog = page.getByRole('dialog');
  await dialog.getByRole('textbox', { name: 'Canonical provider', exact: true }).fill(provider);
  await dialog.getByRole('textbox', { name: 'Aliases (one per line)', exact: true }).fill('invalid-prefix:value');
  await dialog.getByRole('button', { name: 'Save', exact: true }).click();
  await expect(dialog.getByText('Unable to save')).toBeVisible();
  await dialog.getByRole('textbox', { name: 'Aliases (one per line)', exact: true }).fill(`name:${provider}`);
  const created = page.waitForResponse(r => r.url().endsWith('/correlation/provider-alias') && r.request().method() === 'POST');
  await dialog.getByRole('button', { name: 'Save', exact: true }).click();
  const response = await created;
  expect(response.ok(), await response.text()).toBeTruthy();
  owned.aliases.push((await response.json()).id);
  await expect(dialog).toHaveCount(0);
  await page.getByRole('button', { name: `Edit aliases for ${provider}`, exact: true }).click();
  await dialog.getByRole('textbox', { name: 'Aliases (one per line)', exact: true }).fill(`name:${provider}\ndistro:${provider}`);
  await dialog.getByRole('button', { name: 'Save', exact: true }).click();
  await expect(dialog).toHaveCount(0);
  await page.reload();
  const row = page.getByRole('row').filter({ has: page.getByText(provider).first() });
  await expect(row).toContainText('Distribution');
  await page.getByRole('button', { name: `Delete aliases for ${provider}`, exact: true }).click();
  await dialog.getByRole('button', { name: 'Delete', exact: true }).click();
  await expect(page.getByRole('button', { name: `Edit aliases for ${provider}`, exact: true })).toHaveCount(0);
});

test('settings changes refresh documents automatically and clear outstanding work', async ({ page, request, owned, seed }) => {
  test.setTimeout(120_000);
  // A dedicated publisher avoids changing interpretation of the baseline advisories.
  const created = await request.post(`${apiURL}/api/v3/correlation/option`, { data: {
    key: 'versionless_purl', publisher_namespace: `https://${randomUUID()}.example.test`, value: true,
  } });
  expect(created.ok(), await created.text()).toBeTruthy();
  owned.options.push((await created.json()).id);
  await page.goto('/correlationstatus');
  // Settings changes now schedule refresh automatically, without requiring a synchronous action.
  await expect.poll(async () => {
    const response = await request.get(`${apiURL}/api/v3/correlation/freshness`);
    const state = await response.json();
    return state.needs_refresh + state.verdict_lag.pending;
  }, { timeout: 90_000 }).toBe(0);
  const summary = page.getByRole('region', { name: 'Correlation summary' });
  await expect(summary.getByText('SBOM extraction', { exact: true })).toBeVisible();
  await expect(summary.getByText('Caught up', { exact: true })).toHaveCount(3);
  await expect(summary.getByRole('progressbar')).toHaveCount(0);
  const panel = page.getByRole('tabpanel');
  await expect(page.getByRole('button', { name: 'SBOM extraction 0 pending', exact: true })).toBeVisible();
  await expect(panel.getByRole('heading', { name: 'No activity to show', exact: true })).toBeVisible();
  await expect(panel.getByText('Caught up', { exact: true })).toHaveCount(0);
  await expect(panel.getByRole('progressbar')).toHaveCount(0);
  for (const stage of ['Advisory extraction', 'Verdicts']) {
    await page.getByRole('button', { name: `${stage} 0 pending`, exact: true }).click();
    await expect(panel.getByRole('heading', { name: 'No activity to show', exact: true })).toBeVisible();
  }
  await page.getByRole('button', { name: 'Pending documents 0 pending', exact: true }).click();
  await expect(panel.getByRole('heading', { name: 'All documents are current', exact: true })).toBeVisible();
  await expect(panel.getByRole('navigation', { name: 'Pagination' })).toHaveCount(2);
  await expect(panel.getByRole('row').filter({ hasText: 's6-urllib3-affected' })).toHaveCount(0);
});
