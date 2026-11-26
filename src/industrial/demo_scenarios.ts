/**
 * Aegis Physical Security & OT Demo Scenarios
 * Phase 6: Deterministic scenarios demonstrating CCTV stream failures, NVR storage warnings,
 * switch cascade correlation, PLC communication loss, and multi-domain recovery.
 */

import { PhysicalSecurityService } from "../physical_security/service.js";
import { OTScadaService } from "../ot_scada/service.js";
import {
  PhysicalOTCorrelator,
  CorrelatedIndustrialIncident,
} from "./correlator.js";

export class IndustrialDemoScenarios {
  private static instance: IndustrialDemoScenarios | null = null;
  private currentActiveScenario: string | null = null;
  private lastCorrelatedIncident: CorrelatedIndustrialIncident | null = null;

  private constructor() {}

  public static getInstance(): IndustrialDemoScenarios {
    if (!IndustrialDemoScenarios.instance) {
      IndustrialDemoScenarios.instance = new IndustrialDemoScenarios();
    }
    return IndustrialDemoScenarios.instance;
  }

  /**
   * Scenario 1: CCTV RTSP Stream Handshake Failure
   * Simulates RTSP stream failure on Camera-001, Camera-002, Camera-003 while network is reachable.
   */
  public async triggerCCTVStreamFailure(organizationId = 1): Promise<{
    scenario: string;
    affectedCameras: number[];
    eventsCount: number;
    description: string;
  }> {
    const physService = PhysicalSecurityService.getInstance();
    const targetAssetIds = [201, 202, 203]; // Camera-001, Camera-002, Camera-003
    let totalEvents = 0;

    for (const assetId of targetAssetIds) {
      const res = await physService.evaluateCameraHealth(
        organizationId,
        assetId,
        {
          forceNetworkUnreachable: false,
          forceStreamStatus: "STREAM_TIMEOUT",
        },
      );
      totalEvents += res.events.length;
    }

    this.currentActiveScenario = "CCTV_STREAM_FAILURE";
    return {
      scenario: "CCTV_STREAM_FAILURE",
      affectedCameras: targetAssetIds,
      eventsCount: totalEvents,
      description:
        "Cameras 201, 202, 203 are network reachable, but RTSP video stream handshake timed out. Feeds marked STREAM_FAILURE.",
    };
  }

  /**
   * Scenario 2: NVR Storage Critical Warning (>95%)
   * Simulates NVR-01 storage exhaustion triggering NVR_STORAGE_CRITICAL.
   */
  public async triggerNVRStorageWarning(organizationId = 1): Promise<{
    scenario: string;
    nvrAssetId: number;
    storageUsedGb: number;
    utilizationPct: number;
    incidentId: number;
    description: string;
  }> {
    const correlator = PhysicalOTCorrelator.getInstance();
    const corr = await correlator.correlateNVRFailure(
      organizationId,
      110,
      "STORAGE_CRITICAL",
    );
    this.lastCorrelatedIncident = corr;
    this.currentActiveScenario = "NVR_STORAGE_CRITICAL";

    return {
      scenario: "NVR_STORAGE_CRITICAL",
      nvrAssetId: 110,
      storageUsedGb: 15600,
      utilizationPct: 98,
      incidentId: corr.incident.id,
      description:
        "NVR-01 storage pool is at 98% utilization (>95% threshold). Raised P2 operational incident.",
    };
  }

  /**
   * Scenario 3: Access Switch Cascade Outage (Access-SW-07 DOWN)
   * 35 cameras become unreachable -> Correlates to ONE operational incident with Switch as root cause.
   */
  public async triggerSwitchCameraCascade(organizationId = 1): Promise<{
    scenario: string;
    switchAssetId: number;
    affectedCamerasCount: number;
    incidentId: number;
    rootCause: string;
    description: string;
  }> {
    const correlator = PhysicalOTCorrelator.getInstance();
    const corr = await correlator.correlateSwitchToCCTVOutage(
      organizationId,
      101,
      "Access-SW-07",
    );
    this.lastCorrelatedIncident = corr;
    this.currentActiveScenario = "SWITCH_CAMERA_CASCADE";

    return {
      scenario: "SWITCH_CAMERA_CASCADE",
      switchAssetId: 101,
      affectedCamerasCount: 35,
      incidentId: corr.incident.id,
      rootCause: "Access-SW-07",
      description:
        "Switch Access-SW-07 is down. 35 cameras lost link. Correlated into 1 P1 incident with root cause Access-SW-07.",
    };
  }

  /**
   * Scenario 4: Industrial PLC Communication Failure
   * Simulates PLC-01 communication failure without affecting safe physical state.
   */
  public async triggerPLCCommunicationFailure(organizationId = 1): Promise<{
    scenario: string;
    plcAssetId: number;
    incidentId: number;
    description: string;
  }> {
    const correlator = PhysicalOTCorrelator.getInstance();
    const corr = await correlator.correlatePLCCommunicationFailure(
      organizationId,
      302,
      "PLC-01",
    );
    this.lastCorrelatedIncident = corr;
    this.currentActiveScenario = "PLC_COMMUNICATION_FAILURE";

    return {
      scenario: "PLC_COMMUNICATION_FAILURE",
      plcAssetId: 302,
      incidentId: corr.incident.id,
      description:
        "Controller PLC-01 communication timeout on Modbus TCP. Telemetry unavailable; no automated write or control action taken.",
    };
  }

  /**
   * Scenario 5: Industrial Switch -> Automation Zone Outage
   */
  public async triggerIndustrialSwitchCascade(organizationId = 1): Promise<{
    scenario: string;
    switchAssetId: number;
    affectedAssetsCount: number;
    incidentId: number;
    description: string;
  }> {
    const correlator = PhysicalOTCorrelator.getInstance();
    const corr = await correlator.correlateIndustrialSwitchToPLCOutage(
      organizationId,
      301,
      "Industrial-SW-01",
    );
    this.lastCorrelatedIncident = corr;
    this.currentActiveScenario = "INDUSTRIAL_SWITCH_CASCADE";

    return {
      scenario: "INDUSTRIAL_SWITCH_CASCADE",
      switchAssetId: 301,
      affectedAssetsCount: corr.affected_assets.length,
      incidentId: corr.incident.id,
      description:
        "Industrial Switch Industrial-SW-01 down. Telemetry for 4 controllers lost. Correlated to 1 incident.",
    };
  }

  /**
   * Scenario 6: Full Multi-Domain Recovery
   * Restores all telemetry, camera streams, and resolves correlated incidents.
   */
  public async triggerRecovery(organizationId = 1): Promise<{
    scenario: string;
    resolvedIncidentId?: number;
    camerasRestored: number;
    nvrRestored: boolean;
    otRestored: boolean;
    description: string;
  }> {
    const physService = PhysicalSecurityService.getInstance();
    const otService = OTScadaService.getInstance();
    const correlator = PhysicalOTCorrelator.getInstance();

    let resolvedIncidentId: number | undefined;
    if (this.lastCorrelatedIncident) {
      await correlator.recoverCorrelatedIncident(
        organizationId,
        this.lastCorrelatedIncident.incident.id,
        "System telemetry and stream integrity verified; auto-recovery successful",
      );
      resolvedIncidentId = this.lastCorrelatedIncident.incident.id;
      this.lastCorrelatedIncident = null;
    }

    // Restore all cameras
    const cams = physService.getCameras(organizationId);
    for (const c of cams) {
      await physService.evaluateCameraHealth(organizationId, c.asset_id, {
        forceNetworkUnreachable: false,
      });
    }

    // Restore NVR
    await physService.evaluateNVRHealth(organizationId, 110, {
      simulatedStorageUsedGb: 11200,
      simulatedRecordingStatus: "RUNNING",
    });

    // Restore OT
    const otAssets = otService.getOTAssets(organizationId);
    for (const a of otAssets) {
      await otService.pollAsset(organizationId, a.asset_id, {
        forceUnreachable: false,
        forcePacketError: false,
      });
    }

    this.currentActiveScenario = null;
    return {
      scenario: "RECOVERY",
      resolvedIncidentId,
      camerasRestored: cams.length,
      nvrRestored: true,
      otRestored: true,
      description:
        "All physical security streams, NVR storage metrics, and OT communication links restored to normal operational state.",
    };
  }

  public getCurrentScenario(): string | null {
    return this.currentActiveScenario;
  }
}
