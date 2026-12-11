/**
 * Cloudflare Worker entrypoint for agent-bus-marketplace.
 * Exports the HTTP fetch handler and the durable ReleaseSecurityWorkflow class.
 */

import type { MarketplaceEnv } from './env';
import { handleMarketplaceRequest } from './router';

export { ReleaseSecurityWorkflow } from './workflows/release-security';

export default {
  async fetch(request: Request, env: MarketplaceEnv, ctx: ExecutionContext): Promise<Response> {
    return handleMarketplaceRequest(request, env, ctx);
  },
} satisfies ExportedHandler<MarketplaceEnv>;
