/**
 * Aegis Enterprise Operations — Maintenance Window Service
 * Manages planned maintenance schedules, differentiates telemetry retention
 * from notification suppression, and prevents alert storms during change windows.
 */

import type { MaintenanceWindow } from "../types.js";

export class MaintenanceService {
  private static instance: MaintenanceService;
  // Map<orgId, Map<windowId, MaintenanceWindow>>
  private windows: Map<number, Map<number, MaintenanceWindow>> = new Map();
  private nextId = 1;

  private constructor() {}

  static getInstance(): MaintenanceService {
    if (!MaintenanceService.instance) {
      MaintenanceService.instance = new MaintenanceService();
    }
    return MaintenanceService.instance;
  }

  reset(): void {
    this.windows.clear();
    this.nextId = 1;
  }

  createWindow(
    orgIdOrData: number | any,
    dataIfFirstIsOrgId?: any,
  ): MaintenanceWindow {
    let orgId: number;
    let data: any;

    if (typeof orgIdOrData === "number") {
      orgId = orgIdOrData;
      data = dataIfFirstIsOrgId;
    } else {
      orgId = orgIdOrData.organization_id || 1;
      data = orgIdOrData;
    }

    const id = this.nextId++;
    const win: MaintenanceWindow = {
      id,
      organization_id: orgId,
      title: data.title,
      description: data.description,
      scope_type:
        data.scope_type ||
        (data.asset_ids ? "ASSET" : data.site ? "SITE" : "GLOBAL"),
      scope_ids: data.scope_ids || data.asset_ids || [],
      start_time: new Date(data.start_time),
      end_time: new Date(data.end_time),
      is_active: data.is_active ?? true,
      suppress_notifications: data.suppress_notifications ?? true,
      suppress_incidents: data.suppress_incidents ?? false,
      created_by: data.created_by,
      created_at: new Date(),
      updated_at: new Date(),
    };

    (win as any).site = data.site;
    (win as any).asset_ids = data.asset_ids || [];

    if (!this.windows.has(orgId)) {
      this.windows.set(orgId, new Map());
    }
    this.windows.get(orgId)!.set(id, win);
    return win;
  }

  listWindows(orgId: number): MaintenanceWindow[] {
    const orgMap = this.windows.get(orgId);
    if (!orgMap) return [];
    return Array.from(orgMap.values());
  }

  getWindowById(id: number, orgId: number): MaintenanceWindow | null {
    const orgMap = this.windows.get(orgId);
    if (!orgMap) return null;
    return orgMap.get(id) || null;
  }

  deleteWindow(id: number, orgId: number): boolean {
    const orgMap = this.windows.get(orgId);
    if (!orgMap) return false;
    return orgMap.delete(id);
  }

  /**
   * Detailed check returning maintenance window details and suppression policy
   */
  checkMaintenance(
    orgId: number,
    assetIdOrIds?: number | null | number[],
    siteIdOrName?: number | null | string,
    now = new Date(),
  ): {
    inMaintenance: boolean;
    window?: MaintenanceWindow;
    suppressNotifications: boolean;
  } {
    const list = this.listWindows(orgId).filter((w) => w.is_active);

    const assetIds: number[] = Array.isArray(assetIdOrIds)
      ? assetIdOrIds
      : typeof assetIdOrIds === "number"
        ? [assetIdOrIds]
        : [];

    for (const win of list) {
      if (now >= win.start_time && now <= win.end_time) {
        if (win.scope_type === "GLOBAL") {
          return {
            inMaintenance: true,
            window: win,
            suppressNotifications: win.suppress_notifications,
          };
        }

        if (win.scope_type === "SITE") {
          const siteMatches =
            (typeof siteIdOrName === "number" &&
              win.scope_ids.includes(siteIdOrName)) ||
            (typeof siteIdOrName === "string" &&
              ((win as any).site === siteIdOrName ||
                win.title.includes(siteIdOrName)));
          if (siteMatches) {
            return {
              inMaintenance: true,
              window: win,
              suppressNotifications: win.suppress_notifications,
            };
          }
        }

        if (win.scope_type === "ASSET" || (win as any).asset_ids) {
          const targetIds = (win as any).asset_ids || win.scope_ids;
          const hasAssetMatch = assetIds.some((id) => targetIds.includes(id));
          if (hasAssetMatch) {
            return {
              inMaintenance: true,
              window: win,
              suppressNotifications: win.suppress_notifications,
            };
          }
        }
      }
    }

    return { inMaintenance: false, suppressNotifications: false };
  }

  /**
   * Evaluates if an asset or site is currently inside an active maintenance window (returns primitive boolean)
   */
  isUnderMaintenance(
    orgId: number,
    assetIdOrIds?: number | null | number[],
    siteIdOrName?: number | null | string,
    now = new Date(),
  ): boolean {
    return this.checkMaintenance(orgId, assetIdOrIds, siteIdOrName, now)
      .inMaintenance;
  }
}
