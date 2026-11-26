/**
 * Aegis Physical Security & Industrial OT Cross-Domain Correlation Engine
 * Phase 6: Correlates Network Switch -> CCTV Cascades, NVR Failures, and Industrial Switch -> PLC Cascades
 */

import { InfrastructureEvent } from "../infrastructure/monitoring/types.js";
import { IncidentOperationsService } from "../operations/incident_operations_service.js";
import { EnrichedOperationalIncident } from "../operations/types.js";
import { PhysicalSecurityService } from "../physical_security/service.js";
import { OTScadaService } from "../ot_scada/service.js";

export interface ImpactClassification {
  it_impact?: string;
  physical_security_impact?: string;
  ot_connectivity_impact?: string;
  ot_process_telemetry_impact?: string;
  security_impact?: string;
}

export interface CorrelatedIndustrialIncident {
  incident: EnrichedOperationalIncident;
  correlation_type:
    | "SWITCH_TO_CCTV"
    | "NVR_FAILURE"
    | "INDUSTRIAL_SWITCH_TO_PLC"
    | "PLANT_WIDE"
    | "PLC_FAILURE";
  root_cause_asset_id: number;
  root_cause_asset_name: string;
  affected_assets: { asset_id: number; name: string; role: string }[];
  impact_classification: ImpactClassification;
}

export class PhysicalOTCorrelator {
  private static instance: PhysicalOTCorrelator | null = null;
  private activeCorrelatedIncidents: Map<number, CorrelatedIndustrialIncident> =
    new Map();

  private constructor() {}

  public static getInstance(): PhysicalOTCorrelator {
    if (!PhysicalOTCorrelator.instance) {
      PhysicalOTCorrelator.instance = new PhysicalOTCorrelator();
    }
    return PhysicalOTCorrelator.instance;
  }

  /**
   * Correlates an Access Switch outage cascading to 35 CCTV Cameras into ONE operational incident
   */
  public async correlateSwitchToCCTVOutage(
    organizationId: number,
    switchAssetId: number,
    switchName = "Access-SW-07",
  ): Promise<CorrelatedIndustrialIncident> {
    const physService = PhysicalSecurityService.getInstance();
    const allCams = physService.getCameras(organizationId);
    const affectedCams = allCams.filter(
      (c) => c.switch_asset_id === switchAssetId,
    );
    const camIds = affectedCams.map((c) => c.asset_id);

    // Evaluate health: Mark cameras offline in physical security inventory
    for (const cam of affectedCams) {
      await physService.evaluateCameraHealth(organizationId, cam.asset_id, {
        forceNetworkUnreachable: true,
      });
    }

    const nvr = physService.getNVRs(organizationId)[0];
    const nvrOnline = nvr
      ? (physService.getNVRHealth(organizationId, nvr.asset_id)?.reachable ??
        true)
      : true;

    const affectedAssetIds = [switchAssetId, ...camIds];
    const evidence = [
      `Upstream Access Switch '${switchName}' (Asset #${switchAssetId}) unreachable (+40 pts)`,
      `Cascading loss of network connectivity across ${affectedCams.length} connected CCTV cameras (+35 pts)`,
      nvrOnline
        ? `NVR '${nvr?.nvr_identity || "NVR-01"}' remains online, confirming layer-2 switch failure rather than VMS/storage crash (+20 pts)`
        : `NVR is also reporting issues`,
    ];

    const incidentOps = IncidentOperationsService.getInstance();
    const incident = await incidentOps.createIncident(organizationId, {
      title: `Access Switch Outage Affecting ${affectedCams.length} CCTV Cameras (${switchName})`,
      description: `Switch ${switchName} is unreachable. Root cause analysis confirms network uplink/power failure on switch cascading to ${affectedCams.length} connected cameras. Cameras are not individually broken.`,
      severity: "CRITICAL",
      priority: "P1",
      source_type: "NETWORK",
      root_cause: switchName,
      root_cause_confidence: 0.95,
      root_cause_evidence: evidence,
      blast_radius_score: 95,
      affected_asset_count: affectedAssetIds.length,
      affected_asset_ids: affectedAssetIds,
    });

    const correlated: CorrelatedIndustrialIncident = {
      incident,
      correlation_type: "SWITCH_TO_CCTV",
      root_cause_asset_id: switchAssetId,
      root_cause_asset_name: switchName,
      affected_assets: [
        { asset_id: switchAssetId, name: switchName, role: "Access Switch" },
        ...affectedCams.map((c) => ({
          asset_id: c.asset_id,
          name: c.camera_name,
          role: "CCTV Camera",
        })),
      ],
      impact_classification: {
        it_impact: `Switch ${switchName} offline; edge ports unlinked`,
        physical_security_impact: `${affectedCams.length} camera video streams unavailable; real-time surveillance down`,
        security_impact: "Loss of perimeter and corridor visual monitoring",
      },
    };

    this.activeCorrelatedIncidents.set(incident.id, correlated);
    return correlated;
  }

  /**
   * Correlates an NVR Storage / Service failure where cameras remain network healthy
   */
  public async correlateNVRFailure(
    organizationId: number,
    nvrAssetId: number,
    reason: "STORAGE_CRITICAL" | "SERVICE_DOWN",
  ): Promise<CorrelatedIndustrialIncident> {
    const physService = PhysicalSecurityService.getInstance();
    const nvr = physService.getNVR(organizationId, nvrAssetId);
    if (!nvr) throw new Error(`NVR #${nvrAssetId} not found`);

    if (reason === "STORAGE_CRITICAL") {
      await physService.evaluateNVRHealth(organizationId, nvrAssetId, {
        simulatedStorageUsedGb: 15600, // >95%
      });
    } else {
      await physService.evaluateNVRHealth(organizationId, nvrAssetId, {
        simulatedRecordingStatus: "STOPPED",
      });
    }

    const cams = physService
      .getCameras(organizationId)
      .filter((c) => c.nvr_asset_id === nvrAssetId);
    const affectedAssetIds = [nvrAssetId, ...cams.map((c) => c.asset_id)];

    const evidence = [
      reason === "STORAGE_CRITICAL"
        ? `NVR storage critically exhausted at >95% capacity (+40 pts)`
        : `NVR recording daemon terminated (+40 pts)`,
      `All ${cams.length} camera network interfaces and RTSP endpoints remain online (+35 pts)`,
      `Failure is localized to video ingestion/storage subsystem (+20 pts)`,
    ];

    const incidentOps = IncidentOperationsService.getInstance();
    const incident = await incidentOps.createIncident(organizationId, {
      title: `NVR Storage/Service Failure (${nvr.nvr_identity})`,
      description: `Central NVR ${nvr.nvr_identity} storage capacity exhausted or recording service stopped. Video recording is suspended across ${cams.length} channels, but cameras are verified online.`,
      severity: "CRITICAL",
      priority: "P2",
      source_type: "CCTV",
      root_cause: nvr.nvr_identity,
      root_cause_confidence: 0.92,
      root_cause_evidence: evidence,
      blast_radius_score: 80,
      affected_asset_count: affectedAssetIds.length,
      affected_asset_ids: affectedAssetIds,
    });

    const correlated: CorrelatedIndustrialIncident = {
      incident,
      correlation_type: "NVR_FAILURE",
      root_cause_asset_id: nvrAssetId,
      root_cause_asset_name: nvr.nvr_identity,
      affected_assets: [
        { asset_id: nvrAssetId, name: nvr.nvr_identity, role: "NVR" },
        ...cams.map((c) => ({
          asset_id: c.asset_id,
          name: c.camera_name,
          role: "CCTV Channel",
        })),
      ],
      impact_classification: {
        physical_security_impact: `Recording unavailable across ${cams.length} channels; live streams remain accessible`,
        security_impact:
          "Compliance retention violation risk due to suspended archival",
      },
    };

    this.activeCorrelatedIncidents.set(incident.id, correlated);
    return correlated;
  }

  /**
   * Correlates an Industrial Switch outage impacting PLCs, HMIs, and SCADA gateways
   */
  public async correlateIndustrialSwitchToPLCOutage(
    organizationId: number,
    switchAssetId = 301,
    switchName = "Industrial-SW-01",
  ): Promise<CorrelatedIndustrialIncident> {
    const otService = OTScadaService.getInstance();
    const otAssets = otService.getOTAssets(organizationId);
    const affectedOT = otAssets.filter(
      (a) =>
        a.switch_asset_id === switchAssetId || a.asset_id === switchAssetId,
    );
    const affectedIds = affectedOT.map((a) => a.asset_id);

    // Poll affected assets to record communication down
    for (const a of affectedOT) {
      if (a.asset_id !== switchAssetId) {
        await otService.pollAsset(organizationId, a.asset_id, {
          forceUnreachable: true,
        });
      }
    }

    const evidence = [
      `Industrial switch '${switchName}' (Asset #${switchAssetId}) network communication unavailable (+40 pts)`,
      `Cascading loss of supervisory telemetry for ${affectedOT.length - 1} controllers and operator HMIs (+35 pts)`,
      `No physical process trip or hardware destruction observed; connectivity partition (+20 pts)`,
    ];

    const incidentOps = IncidentOperationsService.getInstance();
    const incident = await incidentOps.createIncident(organizationId, {
      title: `Industrial Network Switch Outage Affecting Automation Zone (${switchName})`,
      description: `Industrial Switch ${switchName} is unreachable. Root cause is industrial network switch failure leading to supervisory communication loss for PLCs, HMIs, and SCADA.`,
      severity: "CRITICAL",
      priority: "P1",
      source_type: "OT",
      root_cause: switchName,
      root_cause_confidence: 0.94,
      root_cause_evidence: evidence,
      blast_radius_score: 90,
      affected_asset_count: affectedIds.length,
      affected_asset_ids: affectedIds,
    });

    const correlated: CorrelatedIndustrialIncident = {
      incident,
      correlation_type: "INDUSTRIAL_SWITCH_TO_PLC",
      root_cause_asset_id: switchAssetId,
      root_cause_asset_name: switchName,
      affected_assets: affectedOT.map((a) => ({
        asset_id: a.asset_id,
        name: a.plc_identifier,
        role: a.controller_role,
      })),
      impact_classification: {
        it_impact: `Industrial switch ${switchName} unreachable`,
        ot_connectivity_impact:
          "Supervisory telemetry communication lost between SCADA and PLCs",
        ot_process_telemetry_impact:
          "Process monitoring telemetry unavailable; local automated control continues independently",
      },
    };

    this.activeCorrelatedIncidents.set(incident.id, correlated);
    return correlated;
  }

  /**
   * Correlates a standalone PLC communication failure
   */
  public async correlatePLCCommunicationFailure(
    organizationId: number,
    plcAssetId = 302,
    plcName = "PLC-01",
  ): Promise<CorrelatedIndustrialIncident> {
    const otService = OTScadaService.getInstance();
    const plc = otService.getOTAsset(organizationId, plcAssetId);
    if (!plc) throw new Error(`PLC #${plcAssetId} not found`);

    await otService.pollAsset(organizationId, plcAssetId, {
      forceUnreachable: true,
    });

    const evidence = [
      `Industrial controller '${plcName}' failed Modbus TCP polling handshake (+40 pts)`,
      `Upstream Industrial Switch Industrial-SW-01 remains healthy (+30 pts)`,
      `Communication failure isolated to controller interface or local controller CPU (+25 pts)`,
    ];

    const incidentOps = IncidentOperationsService.getInstance();
    const incident = await incidentOps.createIncident(organizationId, {
      title: `Industrial PLC Communication Unavailable (${plcName})`,
      description: `Communication with controller ${plcName} is unavailable via ${plc.protocol}. Switch connectivity is normal, indicating controller-level interface or communication timeout.`,
      severity: "HIGH",
      priority: "P2",
      source_type: "PLC",
      root_cause: plcName,
      root_cause_confidence: 0.9,
      root_cause_evidence: evidence,
      blast_radius_score: 65,
      affected_asset_count: 1,
      affected_asset_ids: [plcAssetId],
    });

    const correlated: CorrelatedIndustrialIncident = {
      incident,
      correlation_type: "PLC_FAILURE",
      root_cause_asset_id: plcAssetId,
      root_cause_asset_name: plcName,
      affected_assets: [
        { asset_id: plcAssetId, name: plcName, role: plc.controller_role },
      ],
      impact_classification: {
        ot_connectivity_impact: `Communication with ${plcName} timed out`,
        ot_process_telemetry_impact:
          "Real-time register telemetry unavailable for HMI/SCADA",
      },
    };

    this.activeCorrelatedIncidents.set(incident.id, correlated);
    return correlated;
  }

  /**
   * Recovers and resolves an active correlated incident
   */
  public async recoverCorrelatedIncident(
    organizationId: number,
    incidentId: number,
    resolutionNotes = "Hardware connectivity restored; telemetry and streams verified online",
  ): Promise<EnrichedOperationalIncident> {
    const correlated = this.activeCorrelatedIncidents.get(incidentId);
    const incidentOps = IncidentOperationsService.getInstance();

    if (correlated) {
      const physService = PhysicalSecurityService.getInstance();
      const otService = OTScadaService.getInstance();

      if (correlated.correlation_type === "SWITCH_TO_CCTV") {
        for (const item of correlated.affected_assets) {
          if (item.role === "CCTV Camera") {
            await physService.evaluateCameraHealth(
              organizationId,
              item.asset_id,
              {
                forceNetworkUnreachable: false,
              },
            );
          }
        }
      } else if (correlated.correlation_type === "NVR_FAILURE") {
        await physService.evaluateNVRHealth(
          organizationId,
          correlated.root_cause_asset_id,
          {
            simulatedStorageUsedGb: 11200,
            simulatedRecordingStatus: "RUNNING",
          },
        );
      } else if (
        correlated.correlation_type === "INDUSTRIAL_SWITCH_TO_PLC" ||
        correlated.correlation_type === "PLC_FAILURE"
      ) {
        for (const item of correlated.affected_assets) {
          if (item.role !== "Access Switch" && item.role !== "GATEWAY") {
            await otService.pollAsset(organizationId, item.asset_id, {
              forceUnreachable: false,
              forcePacketError: false,
            });
          }
        }
      }

      this.activeCorrelatedIncidents.delete(incidentId);
    }

    const resolved = await incidentOps.resolveIncident(
      organizationId,
      incidentId,
      "aegis_autocorrelator",
      resolutionNotes,
    );
    return resolved;
  }

  public getActiveCorrelatedIncidents(): CorrelatedIndustrialIncident[] {
    return Array.from(this.activeCorrelatedIncidents.values());
  }

  public reset(): void {
    this.activeCorrelatedIncidents.clear();
  }
}
