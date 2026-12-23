import { expect, it } from "@effect/vitest";
import { Cause, Effect, Exit, Option } from "effect";
import { vi } from "vitest";

import { mockCommandSettings, VALID_REF } from "../../../tests/helpers/command-mocks.ts";
import { readSession } from "../../auth/irnbru.ts";
import { CommandProject } from "../../command-internal/command-project.service.ts";
import { registerSsoProject } from "./sso.project.ts";

vi.mock("../../auth/irnbru.ts", () => ({ readSession: vi.fn(), writeSession: vi.fn() }));

it.effect("checks the reconciled endpoint before reading an IrnBru credential", () =>
  Effect.gen(function* () {
    const project = yield* registerSsoProject(
      VALID_REF,
      Option.some({ name: "custom", apiUrl: "https://api.example.test" }),
    );
    expect(project).toBeDefined();
    const result = yield* Effect.exit(project!.token);
    expect(Exit.isFailure(result) && Cause.pretty(result.cause)).toContain(
      "Unsupported IrnBru credential endpoint",
    );
    expect(readSession).not.toHaveBeenCalled();
  }).pipe(
    Effect.provide(mockCommandSettings({ workdir: "/", accessToken: Option.none() })),
    Effect.provideService(CommandProject, { register: () => Effect.void, drain: Effect.void }),
  ),
);
