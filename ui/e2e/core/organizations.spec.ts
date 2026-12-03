import { randomUUID } from 'node:crypto';
import { test, expect, apiURL, navigate } from '../support';

const issuer = 'Red Hat Product Security';
const missingId = '00000000-0000-0000-0000-000000000000';

test('organizations support search, direct detail links, and issued advisories', async ({ page, request, seed }) => {
  const advisory = await request.get(`${apiURL}/api/v3/advisory/urn:uuid:${seed.csaf}`);
  expect(advisory.ok()).toBeTruthy();
  const { identifier, issuer: { id } } = await advisory.json();
  const detailsPath = `/api/v4/organization/${id}`;
  const advisoriesPath = `${detailsPath}/advisory`;
  const legacy = await request.get(`${apiURL}/api/v3/organization/${id}`);
  expect(legacy.ok()).toBeTruthy();
  const { advisories: legacyAdvisories, ...metadata } = await legacy.json();
  expect(legacyAdvisories).toHaveLength(2);
  const overview = await request.get(`${apiURL}${detailsPath}`);
  expect(overview.ok()).toBeTruthy();
  expect(await overview.json()).toEqual(metadata);
  const issued = [];
  for (const offset of [0, 1]) {
    const response = await request.get(`${apiURL}${advisoriesPath}?limit=1&total=true&offset=${offset}`);
    expect(response.ok()).toBeTruthy();
    const { items, total } = await response.json();
    expect(total).toBe(2);
    expect(items).toHaveLength(1);
    issued.push(items[0].uuid);
  }
  expect(issued).toEqual(legacyAdvisories.map((item: { uuid: string }) => item.uuid).sort());

  const organizationRequests: string[] = [];
  page.on('request', request => {
    const { pathname } = new URL(request.url());
    if (pathname === detailsPath || pathname === advisoriesPath) organizationRequests.push(pathname);
  });

  await page.goto('/');
  await navigate(page, 'Organizations');
  const search = page.getByRole('textbox', { name: 'Search organizations' });
  const organization = page.getByRole('link', { name: issuer, exact: true })
    .and(page.locator(`a[href$="/organization/${id}"]`));

  await search.fill('Red Hat');
  await expect(organization).toBeVisible();
  await search.fill('name=e2e-no-such-organization');
  await expect(page.getByRole('heading', { name: 'No organizations found' })).toBeVisible();
  await search.clear();
  await expect(page.getByRole('row').nth(1)).toBeVisible();

  const query = `name=${issuer}&name~Red Hat`;
  const pending = page.waitForResponse(response => {
    const url = new URL(response.url());
    return url.pathname === '/api/v3/organization' && url.searchParams.get('q') === query;
  });
  await search.fill(query);
  expect((await pending).ok()).toBeTruthy();
  await expect(organization).toBeVisible();
  await organization.click();
  await expect(page).toHaveURL(new RegExp(`/organization/${id}$`));
  await page.reload();
  await expect(page.getByRole('heading', { name: issuer, exact: true })).toBeVisible();
  await expect(page.getByText(id, { exact: true })).toBeVisible();
  expect(organizationRequests).toContain(detailsPath);
  expect(organizationRequests).not.toContain(advisoriesPath);
  await expect(page.getByRole('navigation', { name: /breadcrumb/i }).getByRole('link', { name: 'Organizations' })).toBeVisible();

  await page.getByRole('navigation', { name: /breadcrumb/i }).getByRole('link', { name: 'Organizations' }).click();
  await expect(search).toHaveValue(query);
  await organization.click();
  await page.getByRole('button', { name: 'Advisories', exact: true }).click();
  const panel = page.getByRole('tabpanel');
  const table = panel.getByRole('grid');
  await expect(table.getByRole('columnheader', { name: 'Advisory', exact: true })).toBeVisible();
  await expect(panel.getByRole('button', { name: /next page/i })).toHaveCount(2);
  const row = table.getByRole('row').filter({ hasText: identifier });
  await expect(row.getByRole('cell', { name: 'CSAF', exact: true })).toBeVisible();
  await row.getByRole('link', { name: identifier, exact: true }).click();
  expect(organizationRequests).toContain(advisoriesPath);
  await expect(page).toHaveURL(new RegExp(`/advisory/${seed.csaf}$`));
  await expect(page.getByRole('heading', { name: identifier, exact: true })).toBeVisible();
});

test('organizations preserve search while paging and reset the offset on a new search', async ({ page }) => {
  const organizations = Array.from({ length: 12 }, (_, index) => ({
    id: randomUUID(),
    name: `Example Organization ${String(index + 1).padStart(2, '0')}`,
    cpe_key: null,
    website: null,
  }));
  await page.route('**/api/v3/organization?*', async route => {
    const { searchParams } = new URL(route.request().url());
    const query = searchParams.get('q') ?? '';
    const offset = Number(searchParams.get('offset'));
    const limit = Number(searchParams.get('limit'));
    const matching = organizations.filter(organization => organization.name.includes(query));
    await route.fulfill({ json: { items: matching.slice(offset, offset + limit), total: matching.length } });
  });

  await page.goto('/organizations');
  const search = page.getByRole('textbox', { name: 'Search organizations' });
  await search.fill('Example Organization');
  const rows = page.getByRole('row').filter({ hasText: 'Example Organization' });
  await expect(rows).toHaveCount(10);

  const next = page.waitForRequest(request => {
    const url = new URL(request.url());
    return url.pathname === '/api/v3/organization' && url.searchParams.get('offset') === '10';
  });
  await page.getByRole('button', { name: /next page/i }).first().click();
  const nextParams = new URL((await next).url()).searchParams;
  expect(nextParams.get('q')).toBe('Example Organization');
  expect(nextParams.get('sort')).toBe('name:asc,id:asc');
  await expect(rows).toHaveCount(2);
  await expect(rows.first()).toContainText('Example Organization 11');

  const reset = page.waitForRequest(request => {
    const url = new URL(request.url());
    return url.pathname === '/api/v3/organization' && url.searchParams.get('q') === 'Example Organization 02';
  });
  await search.fill('Example Organization 02');
  expect(new URL((await reset).url()).searchParams.get('offset')).toBe('0');
  await expect(rows).toHaveCount(1);
  await expect(rows.first()).toContainText('Example Organization 02');
});

test.describe('missing organization', () => {
  test.use({ allowedApiErrors: [`/api/v4/organization/${missingId}`] });

  test('shows a not-found state with a link back to organizations', async ({ page }) => {
    await page.goto(`/organization/${missingId}`);
    await expect(page.getByRole('heading', { name: 'Organization not found' })).toBeVisible();
    await page.getByRole('navigation', { name: /breadcrumb/i }).getByRole('link', { name: 'Organizations' }).click();
    await expect(page.getByRole('heading', { name: 'Organizations', exact: true })).toBeVisible();
  });
});
