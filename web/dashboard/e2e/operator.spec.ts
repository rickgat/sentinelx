import { expect, test } from "@playwright/test";

import { ADMIN_USER, login } from "./helpers/auth";

const planned = {
  id: "m1",
  engagement_name: "Shop",
  goal: "Is the shop ready?",
  status: "planned",
  expectations: [
    {
      text: "No high findings",
      suggested: false,
      interpretation: "No finding of severity high or worse",
    },
  ],
  steps: [{ kind: "web", target: "shop.example.com", status: "pending", finding_count: 0 }],
  skipped_targets: [],
  notes: [],
  planned_by: "stub",
  timing: { plan_ms: 900, manual_estimate_minutes: 30 },
  created_at: "2026-01-01T00:00:00Z",
};

const done = {
  ...planned,
  status: "completed",
  outcome: "not_met",
  unexpected: ["[critical] Something nobody asked about"],
  conclusion: "0 of 1 expectations met.",
  advice: "Turn on HTTPS.",
  advised_by: "stub",
  timing: { ...planned.timing, test_ms: 2000, advice_ms: 100 },
  steps: [
    {
      kind: "web",
      target: "shop.example.com",
      status: "completed",
      finding_count: 1,
      duration_ms: 1900,
    },
  ],
  expectations: [
    {
      ...planned.expectations[0],
      verdict: {
        status: "not_met",
        reason: "1 finding(s) contradict this.",
        evidence: ["[high] HTTPS does not work (shop.example.com)"],
      },
    },
  ],
};

test("operator plans first, tests only after Start, and shows verdicts", async ({
  page,

}) => {
  const calls: string[] = [];
  let body: Record<string, unknown> = {};
  await page.route("**/api/operator/missions**", async (route) => {
    const path = new URL(route.request().url()).pathname;
    calls.push(`${route.request().method()} ${path}`);
    if (path.endsWith("/start")) {
      await route.fulfill({ json: { data: { ...planned, status: "running" } } });
    } else if (route.request().method() === "POST") {
      body = route.request().postDataJSON();
      await route.fulfill({ json: { data: planned } });
    } else {
      await route.fulfill({ json: { data: done } });
    }
  });

  await login(page, ADMIN_USER);
  await page.goto("/dashboard/operator");
  await expect(page.getByTestId("operator-form")).toBeVisible();
  await page.getByLabel("Goal").fill("Is the shop ready?");
  await page.getByLabel(/Expected results/).fill("No high findings\n\n");
  await page.getByLabel(/by hand/).fill("30");
  await page.getByRole("button", { name: "Make a plan" }).click();

  const mission = page.getByTestId("mission");
  await expect(mission).toContainText("Check: No finding of severity high or worse");
  expect(body).toMatchObject({
    expectations: ["No high findings"],
    manual_estimate_minutes: 30,
  });
  expect(calls).toEqual(["POST /api/operator/missions"]);

  await mission.getByRole("button", { name: "Start testing" }).click();
  await expect(mission).toContainText("Expectations not met", { timeout: 10_000 });
  await expect(mission).toContainText("[high] HTTPS does not work");
  await expect(page.getByTestId("mission-unexpected")).toContainText("nobody asked");
  await expect(page.getByTestId("mission-conclusion")).toHaveText("0 of 1 expectations met.");
  await expect(page.getByTestId("mission-advice")).toContainText("Turn on HTTPS.");
  await expect(page.getByTestId("mission-comparison")).toContainText("600 times faster");
  expect(calls).toContain("POST /api/operator/missions/m1/start");
});
