import { Effect, Option } from "effect";

import { accessTokenForProfile } from "../../auth/command-credentials.layer.ts";
import { CommandProject } from "../../command-internal/command-project.service.ts";
import { CommandSettings } from "../../config/command-settings.service.ts";

/** Share one lazy profile lookup between the mutation and executor-owned cache fill. */
export const registerSsoProject = Effect.fnUntraced(function* (
  ref: string,
  profile: Option.Option<{ readonly name: string; readonly apiUrl: string }>,
) {
  const project = yield* CommandProject;
  if (Option.isNone(profile)) {
    yield* project.register(ref);
    return undefined;
  }

  const { name, apiUrl } = profile.value;
  const token = yield* Effect.cached(accessTokenForProfile(name, apiUrl));
  // Completion outlives the handler's API client. Retain only credential dependencies.
  const settings = yield* CommandSettings;
  yield* project.register(ref, {
    apiUrl,
    accessToken: token.pipe(
      Effect.provideService(CommandSettings, settings),
      Effect.interruptible,
      Effect.orElseSucceed(() => Option.none()),
    ),
  });
  return { apiUrl, token };
});
