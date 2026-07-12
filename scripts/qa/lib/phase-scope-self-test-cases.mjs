export const MALFORMED_REQUIREMENTS = [
  "1:1",
  "1,1:2",
  "1,2:2",
  ":2",
  "1:",
  "1,,2:3",
  "1/child:2",
  "1$:2",
  "1-2",
]

export function duplicateCases(plan, ledger) {
  return [
    ["--phase-plan", plan, "--phase-plan", plan, "--ledger", ledger],
    ["--phase-plan", plan, "--ledger", ledger, "--ledger", ledger],
    [
      "--phase-plan",
      plan,
      "--ledger",
      ledger,
      "--deny-original-ids",
      "98",
      "--deny-original-ids",
      "99",
    ],
    ["--phase-plan", plan, "--ledger", ledger, "--evidence", "one.txt", "--evidence", "two.txt"],
    ["--self-test", "--inject-denied-id", "98", "--inject-denied-id", "99"],
  ]
}

export function badCases(planReference, good) {
  return [
    ["bad-json", "{nope}\n", /malformed JSON/u],
    ["missing-plan", JSON.stringify({ event: "task-completed", task: "1" }), /missing plan/u],
    [
      "non-string-plan",
      JSON.stringify({ event: "task-completed", plan: 42, task: "1" }),
      /invalid plan/u,
    ],
    [
      "wrong-phase-02",
      JSON.stringify({ event: "work-selected", plan: planReference, task: "phase-02" }),
      /out-of-plan/u,
    ],
    [
      "wrong-phase-99",
      JSON.stringify({ event: "work-selected", plan: planReference, task: "phase-99" }),
      /out-of-plan/u,
    ],
    [
      "out-of-plan",
      JSON.stringify({ event: "task-completed", plan: planReference, task: "3" }),
      /out-of-plan/u,
    ],
    [
      "escape",
      JSON.stringify({
        event: "task-completed",
        plan: planReference,
        task: "1",
        changed_files: ["../x"],
      }),
      /escaping/u,
    ],
    [
      "out-of-contract",
      JSON.stringify({
        event: "task-completed",
        plan: planReference,
        task: "1",
        changed_files: ["outside/x"],
      }),
      /out-of-contract/u,
    ],
    [
      "bad-order",
      good
        .slice()
        .reverse()
        .map((record) => JSON.stringify(record))
        .join("\n"),
      /bad completion order/u,
    ],
    [
      "plan-mismatch",
      JSON.stringify({
        event: "task-completed",
        plan: "/tmp/not-the-selected-plan.md",
        task: "1",
      }),
      /no ledger records match selected phase plan/u,
    ],
    [
      "server-product",
      JSON.stringify({
        event: "task-completed",
        plan: planReference,
        task: "1",
        changed_files: ["apps/server/src/main.ts"],
      }),
      /forbidden/u,
    ],
    [
      "ios-product",
      JSON.stringify({
        event: "task-completed",
        plan: planReference,
        task: "1",
        changed_files: ["apps/ios/PRFWallet/App.swift"],
      }),
      /forbidden/u,
    ],
    [
      "android-product",
      JSON.stringify({
        event: "task-completed",
        plan: planReference,
        task: "1",
        changed_files: ["apps/android/src/main/App.kt"],
      }),
      /forbidden/u,
    ],
    [
      "completed-missing-files",
      JSON.stringify({ event: "task-completed", plan: planReference, task: "1" }),
      /requires changed_files/u,
    ],
    [
      "completed-null-files",
      JSON.stringify({
        event: "task-completed",
        plan: planReference,
        task: "1",
        changed_files: null,
      }),
      /changed_files must be an array/u,
    ],
    [
      "completed-object-files",
      JSON.stringify({
        event: "task-completed",
        plan: planReference,
        task: "1",
        changed_files: {},
      }),
      /changed_files must be an array/u,
    ],
    [
      "completed-string-files",
      JSON.stringify({
        event: "task-completed",
        plan: planReference,
        task: "1",
        changed_files: "scripts/qa/x.mjs",
      }),
      /changed_files must be an array/u,
    ],
    [
      "remediation-completed-missing-files",
      JSON.stringify({ event: "remediation-completed", plan: planReference, task: "1/remediate" }),
      /requires non-empty changed_files/u,
    ],
    [
      "remediation-completed-empty-files",
      JSON.stringify({
        event: "remediation-completed",
        plan: planReference,
        task: "1/remediate",
        changed_files: [],
      }),
      /requires non-empty changed_files/u,
    ],
    ...rejectedCompletionEvents(planReference),
    ...rejectedEvents(planReference),
    ...rejectedTasks(planReference),
  ]
}

function rejectedCompletionEvents(planReference) {
  return [
    ["task-not-completed", "task-not-completed"],
    ["task-disapproved", "task-disapproved"],
    ["completed", "completed", /unsupported completion event/u],
    ["approved", "approved"],
    ["task-completed-extra", "task-completed-extra", /unsupported completion event/u],
  ].map(([name, event, expected = /required predecessor completion is missing/u]) => [
    name,
    [
      JSON.stringify({ event, plan: planReference, task: "1" }),
      JSON.stringify({
        event: "task-completed",
        plan: planReference,
        task: "2",
        changed_files: [],
      }),
    ].join("\n"),
    expected,
  ])
}

function rejectedEvents(planReference) {
  return [
    ["missing-event", undefined, /missing event/u],
    ["null-event", null, /invalid event/u],
    ["number-event", 42, /invalid event/u],
    ["object-event", { id: "task-started" }, /invalid event/u],
    ["empty-event", "", /invalid event/u],
    ["whitespace-event", "   ", /invalid event/u],
    ["slash-event", "/", /invalid event/u],
    ["uppercase-event", "Task-Completed", /invalid event/u],
    ["nul-event", "\0", /invalid event/u],
  ].map(([name, event, expected]) => [
    name,
    JSON.stringify({ event, plan: planReference, task: "1" }),
    expected,
  ])
}

function rejectedTasks(planReference) {
  return [
    ["missing-task", undefined, /missing task/u],
    ["null-task", null, /invalid task/u],
    ["number-task", 42, /invalid task/u],
    ["object-task", { id: "1" }, /invalid task/u],
    ["empty-task", "", /invalid task/u],
    ["whitespace-task", "   ", /invalid task/u],
    ["slash-task", "///", /invalid task/u],
    ["trailing-slash-task", "1/", /invalid task/u],
    ["duplicate-slash-task", "1//child", /invalid task/u],
    ["suffix-whitespace-task", "1/foo bar", /invalid task/u],
    ["suffix-nul-task", "1/foo\0bar", /invalid task/u],
    ["dot-suffix-task", "1/.", /invalid task/u],
    ["parent-suffix-task", "1/..", /invalid task/u],
    ["backslash-suffix-task", "1/foo\\bar", /invalid task/u],
  ].map(([name, task, expected]) => [
    name,
    JSON.stringify({
      event: "task-not-completed",
      plan: planReference,
      task,
      changed_files: ["../x"],
    }),
    expected,
  ])
}
