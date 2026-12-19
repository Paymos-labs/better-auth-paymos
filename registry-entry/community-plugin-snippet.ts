/**
 * Ready-to-submit entry for `better-auth/better-auth` -> `docs/lib/community-plugins-data.ts`
 * (displayed at https://www.better-auth.com/docs/plugins/community-plugins).
 */
export interface CommunityPlugin {
  name: string;
  url: string;
  description: string;
  author: {
    name: string;
    github: string;
    avatar: string;
  };
}

export const paymosCommunityPluginEntry: CommunityPlugin = {
  name: "@paymos/better-auth",
  url: "https://github.com/Paymos-labs/better-auth-paymos",
  description:
    "Zero-dependency Paymos custodial crypto payment plugin for Better Auth — authenticated invoice endpoints with session client_id binding, 4 stablecoins (USDT, USDC, USD1, DAI) and gold-backed XAUT, constant-time X-Webhook-Signature verification, RFC 9457 ProblemDetails, and typed client plugin.",
  author: {
    name: "Paymos Labs",
    github: "Paymos-labs",
    avatar: "https://github.com/Paymos-labs.png",
  },
};
