/**
 * Aegis Enterprise Infrastructure Monitoring — Config & Credential Store
 * Manages Monitoring Configurations and Credentials with:
 * - Strict multi-tenant isolation (all methods enforce organization_id)
 * - Zero Credential Leakage: secrets (snmp_community, v3 secrets) are stripped before API/UI return
 * - Default configuration generator tailored by asset category (Switch, Server, Router, Firewall, etc.)
 */

import type {
  MonitoringConfiguration,
  MonitoringCredential,
  MonitoringThresholds,
  AssetCategory,
} from "./types.js";

export const DEFAULT_THRESHOLDS: MonitoringThresholds = {
  latency_warn_ms: 100,
  latency_crit_ms: 300,
  packet_loss_warn_pct: 10,
  packet_loss_crit_pct: 50,
  cpu_warn_pct: 80,
  cpu_crit_pct: 90,
  memory_warn_pct: 85,
  memory_crit_pct: 95,
  disk_warn_pct: 85,
  disk_crit_pct: 95,
  interface_util_warn_pct: 80,
};

export class MonitoringConfigStore {
  private static instance: MonitoringConfigStore;

  // In-memory registry (keyed by asset_id and cred_id)
  private configs: Map<number, MonitoringConfiguration> = new Map();
  private credentials: Map<number, MonitoringCredential> = new Map();
  private nextConfigId = 1;
  private nextCredId = 1;

  private constructor() {}

  public static getInstance(): MonitoringConfigStore {
    if (!MonitoringConfigStore.instance) {
      MonitoringConfigStore.instance = new MonitoringConfigStore();
    }
    return MonitoringConfigStore.instance;
  }

  // ─── Default Config Generator ───────────────────────────────────────────────

  createDefaultConfig(
    assetId: number,
    orgId: number,
    category: AssetCategory | string = "SERVER",
  ): MonitoringConfiguration {
    const isNetwork = ["SWITCH", "ROUTER", "FIREWALL", "NETWORK"].includes(
      category.toUpperCase(),
    );
    const isServer = ["SERVER", "COMPUTE", "DATABASE", "APPLICATION"].includes(
      category.toUpperCase(),
    );

    const config: MonitoringConfiguration = {
      id: this.nextConfigId++,
      asset_id: assetId,
      organization_id: orgId,
      enabled: true,
      icmp_enabled: true,
      snmp_enabled: isNetwork,
      server_monitoring_enabled: isServer,
      tcp_checks_enabled: isServer,
      icmp_interval_sec: 30,
      snmp_interval_sec: 60,
      server_interval_sec: 60,
      tcp_interval_sec: 60,
      timeout_ms: 3000,
      retry_count: 2,
      consecutive_failure_threshold: 3,
      consecutive_recovery_threshold: 2,
      snmp_credential_id: null,
      tcp_ports: isServer ? [22, 80, 443, 5432] : isNetwork ? [22, 443] : [80],
      monitored_services: isServer ? ["postgres", "nginx", "sshd"] : [],
      thresholds: { ...DEFAULT_THRESHOLDS },
      created_at: new Date(),
      updated_at: new Date(),
    };

    this.configs.set(assetId, config);
    return config;
  }

  // ─── Configuration CRUD (Tenant-Safe) ──────────────────────────────────────

  getConfigByAssetId(
    assetId: number,
    orgId: number,
  ): MonitoringConfiguration | null {
    const config = this.configs.get(assetId);
    if (!config) return null;
    if (orgId !== 0 && config.organization_id !== orgId) {
      return null; // Cross-tenant boundary protection
    }
    return config;
  }

  upsertConfig(
    assetId: number,
    orgId: number,
    data: Partial<MonitoringConfiguration>,
  ): MonitoringConfiguration {
    let existing = this.getConfigByAssetId(assetId, orgId);
    if (!existing) {
      existing = this.createDefaultConfig(assetId, orgId);
    }

    const updated: MonitoringConfiguration = {
      ...existing,
      ...data,
      asset_id: assetId,
      organization_id: orgId,
      thresholds: {
        ...existing.thresholds,
        ...(data.thresholds || {}),
      },
      updated_at: new Date(),
    };

    this.configs.set(assetId, updated);
    return updated;
  }

  listConfigs(orgId: number): MonitoringConfiguration[] {
    const list: MonitoringConfiguration[] = [];
    for (const conf of this.configs.values()) {
      if (orgId === 0 || conf.organization_id === orgId) {
        list.push(conf);
      }
    }
    return list;
  }

  // ─── Credential Management & Zero-Leakage Sanitization ─────────────────────

  createCredential(
    orgId: number,
    data: Omit<MonitoringCredential, "id" | "created_at" | "updated_at">,
  ): MonitoringCredential {
    const cred: MonitoringCredential = {
      ...data,
      id: this.nextCredId++,
      organization_id: orgId,
      created_at: new Date(),
      updated_at: new Date(),
    };
    this.credentials.set(cred.id, cred);
    return cred;
  }

  getCredentialById(id: number, orgId: number): MonitoringCredential | null {
    const cred = this.credentials.get(id);
    if (!cred) return null;
    if (orgId !== 0 && cred.organization_id !== orgId) return null;
    return cred;
  }

  listCredentials(
    orgId: number,
  ): Omit<
    MonitoringCredential,
    "snmp_community" | "snmp_v3_auth_secret" | "snmp_v3_priv_secret"
  >[] {
    const list = [];
    for (const cred of this.credentials.values()) {
      if (orgId === 0 || cred.organization_id === orgId) {
        list.push(this.sanitizeCredential(cred));
      }
    }
    return list;
  }

  deleteCredential(id: number, orgId: number): boolean {
    const cred = this.getCredentialById(id, orgId);
    if (!cred) return false;
    return this.credentials.delete(id);
  }

  /**
   * Strips all plaintext secrets before returning to API or frontend clients.
   * NEVER returns passwords or community strings.
   */
  sanitizeCredential(cred: MonitoringCredential) {
    const {
      snmp_community,
      snmp_v3_auth_secret,
      snmp_v3_priv_secret,
      ...safeCred
    } = cred;
    return {
      ...safeCred,
      has_community: Boolean(snmp_community),
      has_auth_secret: Boolean(snmp_v3_auth_secret),
      has_priv_secret: Boolean(snmp_v3_priv_secret),
    };
  }

  reset(): void {
    this.configs.clear();
    this.credentials.clear();
    this.nextConfigId = 1;
    this.nextCredId = 1;
  }
}

export const configStore = MonitoringConfigStore.getInstance();
