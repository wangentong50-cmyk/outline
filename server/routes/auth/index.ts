import passport from "@outlinewiki/koa-passport";
import Koa from "koa";
import bodyParser from "koa-body";
import Router from "@koa/router";
import { toError } from "@shared/utils/error";
import { AuthenticationError } from "@server/errors";
import Logger from "@server/logging/Logger";
import authMiddleware from "@server/middlewares/authentication";
import coalesceBody from "@server/middlewares/coaleseBody";
import { Collection, Team, View } from "@server/models";
import AuthenticationHelper from "@server/models/helpers/AuthenticationHelper";
import type { AppState, AppContext } from "@server/types";
import { verifyCSRFToken } from "@server/middlewares/csrf";
import { clearCSRFCookie } from "@server/utils/csrf";
import { getUserForJWT } from "@server/utils/jwt";

const app = new Koa<AppState, AppContext>();
const router = new Router();

router.use(passport.initialize());

// dynamically register available authentication provider routes
void (async () => {
  // A provider whose router fails to resolve, for example OIDC discovery
  // against a temporarily unavailable issuer, must not crash the process
  // with an unhandled rejection or prevent the other providers mounting.
  const resolvedRouters = await Promise.allSettled(
    AuthenticationHelper.providers.map((provider) =>
      Promise.resolve(provider.value.router)
    )
  );

  // The OAuth actor must come from the browser session, not a link.
  router.use(authMiddleware({ optional: true, transports: ["cookie"] }));
  for (const result of resolvedRouters) {
    if (result.status === "rejected") {
      Logger.error(
        "Failed to register authentication provider routes",
        toError(result.reason)
      );
    } else if (result.value) {
      router.use("/", result.value.routes());
    }
  }
})();

router.get("/redirect", async (ctx: AppContext) => {
  const { token } = ctx.request.query;
  if (typeof token !== "string") {
    throw AuthenticationError("Missing token");
  }

  // Transfer tokens are only accepted here, to be exchanged for a session.
  const { user, service } = await getUserForJWT(token, ["transfer"]);

  const expires = user.team.sessionExpiresAt;
  const jwtToken = user.getSessionToken(expires, service);

  // ensure that the lastActiveAt on user is updated to prevent replay requests
  await user.updateActiveAt(ctx, true);

  ctx.cookies.set("accessToken", jwtToken, {
    sameSite: "lax",
    expires,
  });
  clearCSRFCookie(ctx);
  const [team, collection, view] = await Promise.all([
    Team.findByPk(user.teamId),
    Collection.findFirstCollectionForUser(user),
    View.findOne({
      where: {
        userId: user.id,
      },
    }),
  ]);

  const defaultCollectionId = team?.defaultCollectionId;

  if (defaultCollectionId) {
    const collection = await Collection.findOne({
      where: {
        id: defaultCollectionId,
        teamId: team.id,
        ownerId: null,
      },
    });

    if (collection) {
      ctx.redirect(`${team.url}${collection.path}`);
      return;
    }
  }

  const hasViewedDocuments = !!view;

  ctx.redirect(
    !hasViewedDocuments && collection
      ? `${team?.url}${collection.path}/recent`
      : `${team?.url}/home`
  );
});

app.use(bodyParser());
app.use(coalesceBody());
app.use(verifyCSRFToken());
app.use(router.routes());

export default app;
