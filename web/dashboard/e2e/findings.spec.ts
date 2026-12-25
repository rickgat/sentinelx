import { expect, test } from "@playwright/test";

import { login, logout } from "./helpers/auth";
import { columnCells } from "./helpers/table";

/**
 * The monolith seeds eight demo findings on first boot, spanning each of the
 * four canonical severity buckets. We assert the table renders every seeded
 * row and that at least one severity badge of each severity is visible.
 *
 * `MIN_SEED_FINDINGS` is a *floor* rather than an exact count so the test
 * stays green if the dev seed set grows in the future — any regression that
 * silently drops rows still trips the assertion.
 */
const MIN_SEED_FINDINGS = 8;
const SEVERITY_LABELS = ["critical", "high", "medium", "low"] as const;

test.describe("findings page", () => {
  test.beforeEach(async ({ page }) => {
    await login(page);
  });

  test.afterEach(async ({ page }) => {
    await logout(page);
  });

  test("renders the eight seed findings", async ({ page }) => {
    await page.goto("/dashboard/findings");

    await expect(
      page.getByRole("heading", { name: "Findings" }),
    ).toBeVisible({ timeout: 5_000 });

    const table = page.getByRole("table");
    await expect(table).toBeVisible({ timeout: 10_000 });

    // Data loads asynchronously via a client-side fetch — wait for tbody
    // to populate before counting.
    const bodyRows = table.locator("tbody tr");
    await expect
      .poll(async () => bodyRows.count(), { timeout: 10_000 })
      .toBeGreaterThanOrEqual(MIN_SEED_FINDINGS);

    // Every row carries a `<SeverityBadge>`.
    const severityCells = await columnCells(page, "Severity");
    const cellCount = await severityCells.count();
    expect(cellCount).toBeGreaterThanOrEqual(MIN_SEED_FINDINGS);
  });

  test("renders a badge for every canonical severity bucket", async ({
    page,
  }) => {
    await page.goto("/dashboard/findings");

    const cells = await columnCells(page, "Severity");

    for (const severity of SEVERITY_LABELS) {
      // Badge component renders the literal severity string inside a span.
      const badge = cells
        .filter({ hasText: new RegExp(`^${severity}$`, "i") })
        .first();
      await expect(badge).toBeVisible({ timeout: 5_000 });
    }
  });

  test("status filter narrows the table to a single status", async ({
    page,
  }) => {
    await page.goto("/dashboard/findings");

    await expect(
      page.getByRole("heading", { name: "Findings" }),
    ).toBeVisible({ timeout: 5_000 });

    const statusCells = await columnCells(page, "Status");
    await page.getByRole("button", { name: /^Status/ }).click();
    await page.getByRole("menuitemcheckbox", { name: /^open$/i }).click();
    await page.keyboard.press("Escape");

    // Every visible row should now display "open".
    const count = await statusCells.count();
    for (let i = 0; i < count; i += 1) {
      await expect(statusCells.nth(i)).toHaveText(/open/i, { timeout: 5_000 });
    }
  });
});
