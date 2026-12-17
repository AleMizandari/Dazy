// What the fleet does now, rather than its settings: development mode,
// origins' health as this server sees them, bans in force.

import { get, put } from "./api";

class Ops {
  development = $state<Record<string, { until: number }>>({});
  origins = $state<Record<string, { address: string; weight: number; healthy: boolean }[]>>({});
  originsFrom = $state("");

  async loadDevelopment() {
    this.development = (await get("/cache/development")).sites;
  }

  async setDevelopment(site: string, on: boolean) {
    await put("/cache/development", { site, on });
    await this.loadDevelopment();
  }

  async loadOrigins() {
    try {
      const answer = await get("/origins");
      this.origins = answer.sites;
      this.originsFrom = answer.server;
    } catch {
      this.origins = {};
    }
  }
}

export const ops = new Ops();
