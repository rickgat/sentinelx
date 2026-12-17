import { expect, test } from "@playwright/test";

import { ADMIN_USER, login, logout } from "./helpers/auth";

/**
 * Threat Landscape smoke spec for `/dashboard/threat-landscape`.
 *
 * Gated by `finding:read` (admin holds `*:*`). Verifies the user-facing
 * flow end to end against the live sx-api: catalog renders, an operator
 * can open a case and walk the four review tabs (case review → attacker
 * process → our defense → our exposure), and defense links resolve to
 * SentinelX modules.
 */
test.describe("Threat Landscape page", () => {
  test.beforeEach(async ({ page }) => {
    await login(page, ADMIN_USER);
  });

  test.afterEach(async ({ page }) => {
    await logout(page);
  });

  test("operator reviews a case: process, defenses and exposure", async ({ page }) => {
    await page.goto("/dashboard/threat-landscape?case=agentic_ai_intrusion");

    await expect(page.getByRole("heading", { name: /^Threat Landscape$/ })).toBeVisible();
    await expect(page.getByText("Attack cases tracked")).toBeVisible();

    const caseButton = page.getByRole("button", {
      name: /Agentic AI-orchestrated intrusion/i,
    });
    await expect(caseButton).toHaveAttribute("aria-current", "true");

    await expect(page.getByText("How AI accelerates this attack")).toBeVisible();

    await page.getByRole("tab", { name: "Attacker process" }).click();
    await expect(page.getByRole("link", { name: /T1046/ }).first()).toBeVisible();
    await expect(page.getByText("What to watch for").first()).toBeVisible();

    await page.getByRole("tab", { name: "Our defense" }).click();
    await expect(page.getByText("P0 — do now")).toBeVisible();
    await expect(page.getByRole("link", { name: /UEBA \+ SOAR workflows/ })).toHaveAttribute(
      "href",
      "/dashboard/ueba",
    );

    await page.getByRole("tab", { name: /Our exposure/ }).click();
    await expect(
      page.getByText(/no findings|active findings? match this case|unavailable/i).first(),
    ).toBeVisible();

    await page.getByRole("tab", { name: "Validate in SentinelX" }).click();
    await expect(page.getByText(/Validate, don.t exploit/i)).toBeVisible();
    await expect(page.getByText(/Positive result:/i).first()).toBeVisible();

    await page.getByRole("tab", { name: "CISO brief" }).click();
    await expect(page.getByText("Executive summary")).toBeVisible({ timeout: 10_000 });
    await expect(page.getByText("Directives for the security team")).toBeVisible();
    await expect(page.getByRole("button", { name: /Download .md/i })).toBeVisible();
  });

  test("selecting another case swaps the detail panel", async ({ page }) => {
    await page.goto("/dashboard/threat-landscape");
    await page
      .getByRole("button", { name: /Prompt injection and hijacking/i })
      .click();
    await expect(
      page.getByRole("heading", { name: /Prompt injection and hijacking/i }),
    ).toBeVisible();
  });
});
