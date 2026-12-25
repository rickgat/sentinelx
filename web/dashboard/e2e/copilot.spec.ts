import { expect, test } from "@playwright/test";

import { login } from "./helpers/auth";

/** The model is stubbed at the proxy: these check the page, not the answer. */
test("copilot shows cited records, flags unknown CVEs and sends history", async ({
  page,
}) => {
  const bodies: { prompt: string; history: { content: string }[] }[] = [];
  await page.route("**/api/copilot/chat", async (route) => {
    bodies.push(route.request().postDataJSON());
    await route.fulfill({
      json: {
        data: {
          reply:
            "Fix **the bucket** [F1]. ![x](https://evil.example/x.png) [go](https://evil.example)",
          model: "stub",
          sources: [
            {
              reference: "F1",
              kind: "finding",
              id: "f0000004-0000-0000-0000-000000000000",
              title: "Public S3 bucket",
              severity: "critical",
            },
          ],
          unverified_cves: ["CVE-2020-0001"],
        },
      },
    });
  });

  await login(page);
  await page.goto("/dashboard/copilot");
  const box = page.getByPlaceholder(/Ask about your findings/);
  await box.fill("What first?");
  await box.press("Enter");

  await expect(page.locator("strong", { hasText: "the bucket" })).toBeVisible();
  await expect(
    page.getByRole("link", { name: /Public S3 bucket/ }),
  ).toHaveAttribute(
    "href",
    "/dashboard/findings/f0000004-0000-0000-0000-000000000000",
  );
  await expect(page.getByText(/added by the model: CVE-2020-0001/)).toBeVisible();
  // Model output can neither load nor link to an outside address.
  await expect(page.locator('[src*="evil"], [href*="evil"]')).toHaveCount(0);

  await box.fill("How?");
  await box.press("Enter");
  await expect.poll(() => bodies.length).toBe(2);
  expect(bodies[1]?.prompt).toBe("How?");
  expect(bodies[1]?.history.map((t) => t.content)[1]).toContain(
    '("Public S3 bucket")',
  );
});
