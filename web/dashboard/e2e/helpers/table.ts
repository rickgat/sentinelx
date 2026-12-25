import { expect, type Locator, type Page } from "@playwright/test";

/** Body cells of the column titled `header`, once the table has rows. */
export async function columnCells(page: Page, header: string): Promise<Locator> {
  const table = page.getByRole("table");
  const heads = table.locator("thead th");
  await expect(heads.filter({ hasText: header }).first()).toBeVisible({ timeout: 10_000 });
  const titles = await heads.allInnerTexts();
  const index = titles.findIndex((t) => t.trim().toLowerCase() === header.toLowerCase());
  expect(index, `column ${header}`).toBeGreaterThanOrEqual(0);
  const cells = table.locator(`tbody tr td:nth-child(${index + 1})`);
  await expect(cells.first()).toBeVisible({ timeout: 10_000 });
  return cells;
}
