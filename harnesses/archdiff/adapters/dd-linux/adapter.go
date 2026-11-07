package adapter

import (
	"fmt"
	"testing"
)

func adxPanicTo(d *AdxD, label string) {
	if r := recover(); r != nil {
		d.Str(label+".panic", AdxNorm(fmt.Sprint(r)))
	}
}

func init() {
	AdxRegister("dd-linux-all", func(tb testing.TB) [][]byte { return nil }, func(in []byte, d *AdxD) {
		if len(in) > 65536 {
			d.Str("skip", "size")
			return
		}
		s := string(in)
		_ = s
		only := adxOnly()
		if only == "" || only == "parseAMConfigReload" {
			func() {
				defer adxPanicTo(d, "parseAMConfigReload")
				r0, r1 := parseAMConfigReload(s)
				d.Any("parseAMConfigReload.r0", r0)
				d.Any("parseAMConfigReload.r1", r1)
			}()
		}
		if only == "" || only == "parseAuditctlRules" {
			func() {
				defer adxPanicTo(d, "parseAuditctlRules")
				r0 := parseAuditctlRules(s)
				d.Any("parseAuditctlRules.r0", r0)
			}()
		}
		if only == "" || only == "parseAuditEventCount" {
			func() {
				defer adxPanicTo(d, "parseAuditEventCount")
				r0 := parseAuditEventCount(s)
				d.Any("parseAuditEventCount.r0", r0)
			}()
		}
		if only == "" || only == "parseAuthLogLine" {
			func() {
				defer adxPanicTo(d, "parseAuthLogLine")
				r0, r1 := parseAuthLogLine(s)
				d.Any("parseAuthLogLine.r0", r0)
				d.Any("parseAuthLogLine.r1", r1)
			}()
		}
		if only == "" || only == "parseENAStats" {
			func() {
				defer adxPanicTo(d, "parseENAStats")
				r0 := parseENAStats(s)
				d.Any("parseENAStats.r0", r0)
			}()
		}
		if only == "" || only == "parseEBSLogPage" {
			func() {
				defer adxPanicTo(d, "parseEBSLogPage")
				r0, r1 := parseEBSLogPage(in)
				d.Any("parseEBSLogPage.r0", r0)
				d.Any("parseEBSLogPage.r1", r1)
			}()
		}
		if only == "" || only == "parseHVBalloonMaxMB" {
			func() {
				defer adxPanicTo(d, "parseHVBalloonMaxMB")
				r0 := parseHVBalloonMaxMB(s)
				d.Any("parseHVBalloonMaxMB.r0", r0)
			}()
		}
		if only == "" || only == "parseAzureStorageProfile" {
			func() {
				defer adxPanicTo(d, "parseAzureStorageProfile")
				r0, r1 := parseAzureStorageProfile(s)
				d.Any("parseAzureStorageProfile.r0", r0)
				d.Any("parseAzureStorageProfile.r1", r1)
			}()
		}
		if only == "" || only == "extractQuoted" {
			func() {
				defer adxPanicTo(d, "extractQuoted")
				r0, r1 := extractQuoted(s)
				d.Any("extractQuoted.r0", r0)
				d.Any("extractQuoted.r1", r1)
			}()
		}
		if only == "" || only == "parseAzureScheduledEvents" {
			func() {
				defer adxPanicTo(d, "parseAzureScheduledEvents")
				r0, r1 := parseAzureScheduledEvents(s)
				d.Any("parseAzureScheduledEvents.r0", r0)
				d.Any("parseAzureScheduledEvents.r1", r1)
			}()
		}
		if only == "" || only == "parseStatUint" {
			func() {
				defer adxPanicTo(d, "parseStatUint")
				r0 := parseStatUint(s)
				d.Any("parseStatUint.r0", r0)
			}()
		}
		if only == "" || only == "parseDarwinCPUUsage" {
			func() {
				defer adxPanicTo(d, "parseDarwinCPUUsage")
				r0 := parseDarwinCPUUsage(s)
				d.Any("parseDarwinCPUUsage.r0", r0)
			}()
		}
		if only == "" || only == "parseCPURangeCount" {
			func() {
				defer adxPanicTo(d, "parseCPURangeCount")
				r0 := parseCPURangeCount(s)
				d.Any("parseCPURangeCount.r0", r0)
			}()
		}
		if only == "" || only == "parseCPUFreqGovernor" {
			func() {
				defer adxPanicTo(d, "parseCPUFreqGovernor")
				r0 := parseCPUFreqGovernor(s)
				d.Any("parseCPUFreqGovernor.r0", r0)
			}()
		}
		if only == "" || only == "parseCPUFreqKHz" {
			func() {
				defer adxPanicTo(d, "parseCPUFreqKHz")
				r0 := parseCPUFreqKHz(s)
				d.Any("parseCPUFreqKHz.r0", r0)
			}()
		}
		if only == "" || only == "parseProcCPUInfo" {
			func() {
				defer adxPanicTo(d, "parseProcCPUInfo")
				r0 := parseProcCPUInfo(s)
				d.Any("parseProcCPUInfo.r0", r0)
			}()
		}
		if only == "" || only == "extractCVEIDs" {
			func() {
				defer adxPanicTo(d, "extractCVEIDs")
				r0 := extractCVEIDs(s)
				d.Any("extractCVEIDs.r0", r0)
			}()
		}
		if only == "" || only == "parseTDNFUpdateInfoJSON" {
			func() {
				defer adxPanicTo(d, "parseTDNFUpdateInfoJSON")
				r0, r1, r2 := parseTDNFUpdateInfoJSON(s)
				d.Any("parseTDNFUpdateInfoJSON.r0", r0)
				d.Any("parseTDNFUpdateInfoJSON.r1", r1)
				d.Any("parseTDNFUpdateInfoJSON.r2", r2)
			}()
		}
		if only == "" || only == "parseTDNFUpdateInfoText" {
			func() {
				defer adxPanicTo(d, "parseTDNFUpdateInfoText")
				r0 := parseTDNFUpdateInfoText(s)
				d.Any("parseTDNFUpdateInfoText.r0", r0)
			}()
		}
		if only == "" || only == "parseTDNFEnabledReposJSON" {
			func() {
				defer adxPanicTo(d, "parseTDNFEnabledReposJSON")
				r0, r1 := parseTDNFEnabledReposJSON(s)
				d.Any("parseTDNFEnabledReposJSON.r0", r0)
				d.Any("parseTDNFEnabledReposJSON.r1", r1)
			}()
		}
		if only == "" || only == "parseTDNFEnabledReposText" {
			func() {
				defer adxPanicTo(d, "parseTDNFEnabledReposText")
				r0 := parseTDNFEnabledReposText(s)
				d.Any("parseTDNFEnabledReposText.r0", r0)
			}()
		}
		if only == "" || only == "parseFuserPIDs" {
			func() {
				defer adxPanicTo(d, "parseFuserPIDs")
				r0 := parseFuserPIDs(s)
				d.Any("parseFuserPIDs.r0", r0)
			}()
		}
		if only == "" || only == "parseFdFlagsWrite" {
			func() {
				defer adxPanicTo(d, "parseFdFlagsWrite")
				r0 := parseFdFlagsWrite(s)
				d.Any("parseFdFlagsWrite.r0", r0)
			}()
		}
		if only == "" || only == "parseSMARTHealth" {
			func() {
				defer adxPanicTo(d, "parseSMARTHealth")
				r0, r1 := parseSMARTHealth(s)
				d.Any("parseSMARTHealth.r0", r0)
				d.Any("parseSMARTHealth.r1", r1)
			}()
		}
		if only == "" || only == "trimSMARTError" {
			func() {
				defer adxPanicTo(d, "trimSMARTError")
				r0 := trimSMARTError(s)
				d.Any("trimSMARTError.r0", r0)
			}()
		}
		if only == "" || only == "parseZFSVdevErrors" {
			func() {
				defer adxPanicTo(d, "parseZFSVdevErrors")
				r0, r1, r2 := parseZFSVdevErrors(s)
				d.Any("parseZFSVdevErrors.r0", r0)
				d.Any("parseZFSVdevErrors.r1", r1)
				d.Any("parseZFSVdevErrors.r2", r2)
			}()
		}
		if only == "" || only == "parseZFSScrubAge" {
			func() {
				defer adxPanicTo(d, "parseZFSScrubAge")
				r0 := parseZFSScrubAge(s)
				d.Any("parseZFSScrubAge.r0", r0)
			}()
		}
		if only == "" || only == "parseProtocols" {
			func() {
				defer adxPanicTo(d, "parseProtocols")
				r0, r1 := parseProtocols(s)
				d.Any("parseProtocols.r0", r0)
				d.Any("parseProtocols.r1", r1)
			}()
		}
		if only == "" || only == "parseNmcliDNS" {
			func() {
				defer adxPanicTo(d, "parseNmcliDNS")
				r0 := parseNmcliDNS(s)
				d.Any("parseNmcliDNS.r0", r0)
			}()
		}
		if only == "" || only == "parseDockerEvents" {
			func() {
				defer adxPanicTo(d, "parseDockerEvents")
				r0, r1 := parseDockerEvents(in)
				d.Any("parseDockerEvents.r0", r0)
				d.Any("parseDockerEvents.r1", r1)
			}()
		}
		if only == "" || only == "normalizeArch" {
			func() {
				defer adxPanicTo(d, "normalizeArch")
				r0 := normalizeArch(s)
				d.Any("normalizeArch.r0", r0)
			}()
		}
		if only == "" || only == "extractJournalMessage" {
			func() {
				defer adxPanicTo(d, "extractJournalMessage")
				r0 := extractJournalMessage(s)
				d.Any("extractJournalMessage.r0", r0)
			}()
		}
		if only == "" || only == "parseQuadletState" {
			func() {
				defer adxPanicTo(d, "parseQuadletState")
				r0, r1, r2 := parseQuadletState(s)
				d.Any("parseQuadletState.r0", r0)
				d.Any("parseQuadletState.r1", r1)
				d.Any("parseQuadletState.r2", r2)
			}()
		}
		if only == "" || only == "parseDRBDResourceLine" {
			func() {
				defer adxPanicTo(d, "parseDRBDResourceLine")
				r0 := parseDRBDResourceLine(s)
				d.Any("parseDRBDResourceLine.r0", r0)
			}()
		}
		if only == "" || only == "parseDRBDSyncLine" {
			func() {
				defer adxPanicTo(d, "parseDRBDSyncLine")
				r0, r1 := parseDRBDSyncLine(s)
				d.Any("parseDRBDSyncLine.r0", r0)
				d.Any("parseDRBDSyncLine.r1", r1)
			}()
		}
		if only == "" || only == "parseNFTInputAccept" {
			func() {
				defer adxPanicTo(d, "parseNFTInputAccept")
				r0, r1 := parseNFTInputAccept(s)
				d.Any("parseNFTInputAccept.r0", r0)
				d.Any("parseNFTInputAccept.r1", r1)
			}()
		}
		if only == "" || only == "parseNFTRange" {
			func() {
				defer adxPanicTo(d, "parseNFTRange")
				r0, r1, r2 := parseNFTRange(s)
				d.Any("parseNFTRange.r0", r0)
				d.Any("parseNFTRange.r1", r1)
				d.Any("parseNFTRange.r2", r2)
			}()
		}
		if only == "" || only == "parseIPTInputAccept" {
			func() {
				defer adxPanicTo(d, "parseIPTInputAccept")
				r0, r1 := parseIPTInputAccept(s)
				d.Any("parseIPTInputAccept.r0", r0)
				d.Any("parseIPTInputAccept.r1", r1)
			}()
		}
		if only == "" || only == "parsePortRange" {
			func() {
				defer adxPanicTo(d, "parsePortRange")
				r0, r1, r2 := parsePortRange(s)
				d.Any("parsePortRange.r0", r0)
				d.Any("parsePortRange.r1", r1)
				d.Any("parsePortRange.r2", r2)
			}()
		}
		if only == "" || only == "parseProcNetTCPListeners" {
			func() {
				defer adxPanicTo(d, "parseProcNetTCPListeners")
				r0 := parseProcNetTCPListeners(s)
				d.Any("parseProcNetTCPListeners.r0", r0)
			}()
		}
		if only == "" || only == "unquote" {
			func() {
				defer adxPanicTo(d, "unquote")
				r0 := unquote(s)
				d.Any("unquote.r0", r0)
			}()
		}
		if only == "" || only == "parseGPUProcesses" {
			func() {
				defer adxPanicTo(d, "parseGPUProcesses")
				r0 := parseGPUProcesses(s)
				d.Any("parseGPUProcesses.r0", r0)
			}()
		}
		if only == "" || only == "parseNvidiaSMILine" {
			func() {
				defer adxPanicTo(d, "parseNvidiaSMILine")
				r0, r1, r2 := parseNvidiaSMILine(s)
				d.Any("parseNvidiaSMILine.r0", r0)
				d.Any("parseNvidiaSMILine.r1", r1)
				d.Err("parseNvidiaSMILine.r2", r2)
			}()
		}
		if only == "" || only == "parseDPMSclk" {
			func() {
				defer adxPanicTo(d, "parseDPMSclk")
				r0, r1 := parseDPMSclk(s)
				d.Any("parseDPMSclk.r0", r0)
				d.Any("parseDPMSclk.r1", r1)
			}()
		}
		if only == "" || only == "parseProcStatUtimeStime" {
			func() {
				defer adxPanicTo(d, "parseProcStatUtimeStime")
				r0, r1, r2 := parseProcStatUtimeStime(s)
				d.Any("parseProcStatUtimeStime.r0", r0)
				d.Any("parseProcStatUtimeStime.r1", r1)
				d.Any("parseProcStatUtimeStime.r2", r2)
			}()
		}
		if only == "" || only == "parseCgroupPath" {
			func() {
				defer adxPanicTo(d, "parseCgroupPath")
				r0 := parseCgroupPath(s)
				d.Any("parseCgroupPath.r0", r0)
			}()
		}
		if only == "" || only == "parseHugePagesMeminfo" {
			func() {
				defer adxPanicTo(d, "parseHugePagesMeminfo")
				r0 := parseHugePagesMeminfo(s)
				d.Any("parseHugePagesMeminfo.r0", r0)
			}()
		}
		if only == "" || only == "parseStorcli" {
			func() {
				defer adxPanicTo(d, "parseStorcli")
				r0, r1, r2 := parseStorcli(s)
				d.Any("parseStorcli.r0", r0)
				d.Any("parseStorcli.r1", r1)
				d.Any("parseStorcli.r2", r2)
			}()
		}
		if only == "" || only == "parseSsacli" {
			func() {
				defer adxPanicTo(d, "parseSsacli")
				r0 := parseSsacli(s)
				d.Any("parseSsacli.r0", r0)
			}()
		}
		if only == "" || only == "parsePortNum" {
			func() {
				defer adxPanicTo(d, "parsePortNum")
				r0 := parsePortNum(s)
				d.Any("parsePortNum.r0", r0)
			}()
		}
		if only == "" || only == "parseIBState" {
			func() {
				defer adxPanicTo(d, "parseIBState")
				r0 := parseIBState(s)
				d.Any("parseIBState.r0", r0)
			}()
		}
		if only == "" || only == "parseFloat" {
			func() {
				defer adxPanicTo(d, "parseFloat")
				r0 := parseFloat(s)
				d.Any("parseFloat.r0", r0)
			}()
		}
		if only == "" || only == "parseFiniteFloat" {
			func() {
				defer adxPanicTo(d, "parseFiniteFloat")
				r0, r1 := parseFiniteFloat(s)
				d.Any("parseFiniteFloat.r0", r0)
				d.Any("parseFiniteFloat.r1", r1)
			}()
		}
		if only == "" || only == "parseIPMISDR" {
			func() {
				defer adxPanicTo(d, "parseIPMISDR")
				r0 := parseIPMISDR(s)
				d.Any("parseIPMISDR.r0", r0)
			}()
		}
		if only == "" || only == "normaliseIPMIStatus" {
			func() {
				defer adxPanicTo(d, "normaliseIPMIStatus")
				r0 := normaliseIPMIStatus(s)
				d.Any("normaliseIPMIStatus.r0", r0)
			}()
		}
		if only == "" || only == "parseISCSISessions" {
			func() {
				defer adxPanicTo(d, "parseISCSISessions")
				r0 := parseISCSISessions(s)
				d.Any("parseISCSISessions.r0", r0)
			}()
		}
		if only == "" || only == "parseK8sNodes" {
			func() {
				defer adxPanicTo(d, "parseK8sNodes")
				r0, r1, r2 := parseK8sNodes(in)
				d.Any("parseK8sNodes.r0", r0)
				d.Any("parseK8sNodes.r1", r1)
				d.Any("parseK8sNodes.r2", r2)
			}()
		}
		if only == "" || only == "parseK8sWarningEvents" {
			func() {
				defer adxPanicTo(d, "parseK8sWarningEvents")
				r0 := parseK8sWarningEvents(s)
				d.Any("parseK8sWarningEvents.r0", r0)
			}()
		}
		if only == "" || only == "parseSELinuxMode" {
			func() {
				defer adxPanicTo(d, "parseSELinuxMode")
				r0 := parseSELinuxMode(s)
				d.Any("parseSELinuxMode.r0", r0)
			}()
		}
		if only == "" || only == "parseSELinuxEnforce" {
			func() {
				defer adxPanicTo(d, "parseSELinuxEnforce")
				r0 := parseSELinuxEnforce(s)
				d.Any("parseSELinuxEnforce.r0", r0)
			}()
		}
		if only == "" || only == "parseApparmorProfiles" {
			func() {
				defer adxPanicTo(d, "parseApparmorProfiles")
				r0 := parseApparmorProfiles(s)
				d.Any("parseApparmorProfiles.r0", r0)
			}()
		}
		if only == "" || only == "extractParenthesized" {
			func() {
				defer adxPanicTo(d, "extractParenthesized")
				r0 := extractParenthesized(s)
				d.Any("extractParenthesized.r0", r0)
			}()
		}
		if only == "" || only == "extractBracketProc" {
			func() {
				defer adxPanicTo(d, "extractBracketProc")
				r0 := extractBracketProc(s)
				d.Any("extractBracketProc.r0", r0)
			}()
		}
		if only == "" || only == "parseSystemdTime" {
			func() {
				defer adxPanicTo(d, "parseSystemdTime")
				r0 := parseSystemdTime(s)
				d.Any("parseSystemdTime.r0", r0)
			}()
		}
		if only == "" || only == "parseLVMRaid" {
			func() {
				defer adxPanicTo(d, "parseLVMRaid")
				r0 := parseLVMRaid(s)
				d.Any("parseLVMRaid.r0", r0)
			}()
		}
		if only == "" || only == "parseLVMFloat" {
			func() {
				defer adxPanicTo(d, "parseLVMFloat")
				r0 := parseLVMFloat(s)
				d.Any("parseLVMFloat.r0", r0)
			}()
		}
		if only == "" || only == "parseVGs" {
			func() {
				defer adxPanicTo(d, "parseVGs")
				r0 := parseVGs(s)
				d.Any("parseVGs.r0", r0)
			}()
		}
		if only == "" || only == "parseLVs" {
			func() {
				defer adxPanicTo(d, "parseLVs")
				r0, r1 := parseLVs(s)
				d.Any("parseLVs.r0", r0)
				d.Any("parseLVs.r1", r1)
			}()
		}
		if only == "" || only == "parseMultiversionKernels" {
			func() {
				defer adxPanicTo(d, "parseMultiversionKernels")
				r0, r1 := parseMultiversionKernels(s)
				d.Any("parseMultiversionKernels.r0", r0)
				d.Any("parseMultiversionKernels.r1", r1)
			}()
		}
		if only == "" || only == "parseInstallonlyLimit" {
			func() {
				defer adxPanicTo(d, "parseInstallonlyLimit")
				r0, r1 := parseInstallonlyLimit(s)
				d.Any("parseInstallonlyLimit.r0", r0)
				d.Any("parseInstallonlyLimit.r1", r1)
			}()
		}
		if only == "" || only == "parseMemcachedStats" {
			func() {
				defer adxPanicTo(d, "parseMemcachedStats")
				r0 := parseMemcachedStats(s)
				d.Any("parseMemcachedStats.r0", r0)
			}()
		}
		if only == "" || only == "parseMTETimestamp" {
			func() {
				defer adxPanicTo(d, "parseMTETimestamp")
				r0 := parseMTETimestamp(s)
				d.Any("parseMTETimestamp.r0", r0)
			}()
		}
		if only == "" || only == "parseMTEFaultEvents" {
			func() {
				defer adxPanicTo(d, "parseMTEFaultEvents")
				r0 := parseMTEFaultEvents(s)
				d.Any("parseMTEFaultEvents.r0", r0)
			}()
		}
		if only == "" || only == "parseMultipathShow" {
			func() {
				defer adxPanicTo(d, "parseMultipathShow")
				r0 := parseMultipathShow(s)
				d.Any("parseMultipathShow.r0", r0)
			}()
		}
		if only == "" || only == "parseMultipathL" {
			func() {
				defer adxPanicTo(d, "parseMultipathL")
				r0 := parseMultipathL(s)
				d.Any("parseMultipathL.r0", r0)
			}()
		}
		if only == "" || only == "parseCapEffHasNetRaw" {
			func() {
				defer adxPanicTo(d, "parseCapEffHasNetRaw")
				r0 := parseCapEffHasNetRaw(s)
				d.Any("parseCapEffHasNetRaw.r0", r0)
			}()
		}
		if only == "" || only == "parsePingGroupRange" {
			func() {
				defer adxPanicTo(d, "parsePingGroupRange")
				r0, r1, r2 := parsePingGroupRange(s)
				d.Any("parsePingGroupRange.r0", r0)
				d.Any("parsePingGroupRange.r1", r1)
				d.Any("parsePingGroupRange.r2", r2)
			}()
		}
		if only == "" || only == "parseSysPingOutput" {
			func() {
				defer adxPanicTo(d, "parseSysPingOutput")
				r0, r1, r2 := parseSysPingOutput(s)
				d.Any("parseSysPingOutput.r0", r0)
				d.Any("parseSysPingOutput.r1", r1)
				d.Any("parseSysPingOutput.r2", r2)
			}()
		}
		if only == "" || only == "parseNetworkctlLinksJSON" {
			func() {
				defer adxPanicTo(d, "parseNetworkctlLinksJSON")
				r0 := parseNetworkctlLinksJSON(s)
				d.Any("parseNetworkctlLinksJSON.r0", r0)
			}()
		}
		if only == "" || only == "parseNetworkctlLinksColumns" {
			func() {
				defer adxPanicTo(d, "parseNetworkctlLinksColumns")
				r0 := parseNetworkctlLinksColumns(s)
				d.Any("parseNetworkctlLinksColumns.r0", r0)
			}()
		}
		if only == "" || only == "parseNginxVersion" {
			func() {
				defer adxPanicTo(d, "parseNginxVersion")
				r0 := parseNginxVersion(s)
				d.Any("parseNginxVersion.r0", r0)
			}()
		}
		if only == "" || only == "parseMachinectlList" {
			func() {
				defer adxPanicTo(d, "parseMachinectlList")
				r0 := parseMachinectlList(s)
				d.Any("parseMachinectlList.r0", r0)
			}()
		}
		if only == "" || only == "parseCPUList" {
			func() {
				defer adxPanicTo(d, "parseCPUList")
				r0 := parseCPUList(s)
				d.Any("parseCPUList.r0", r0)
			}()
		}
		if only == "" || only == "parseNVMeTemp" {
			func() {
				defer adxPanicTo(d, "parseNVMeTemp")
				r0 := parseNVMeTemp(s)
				d.Any("parseNVMeTemp.r0", r0)
			}()
		}
		if only == "" || only == "parseBitmask" {
			func() {
				defer adxPanicTo(d, "parseBitmask")
				r0 := parseBitmask(s)
				d.Any("parseBitmask.r0", r0)
			}()
		}
		if only == "" || only == "parseInt" {
			func() {
				defer adxPanicTo(d, "parseInt")
				r0 := parseInt(s)
				d.Any("parseInt.r0", r0)
			}()
		}
		if only == "" || only == "parseInt64" {
			func() {
				defer adxPanicTo(d, "parseInt64")
				r0 := parseInt64(s)
				d.Any("parseInt64.r0", r0)
			}()
		}
		if only == "" || only == "parseVirtioRingCounters" {
			func() {
				defer adxPanicTo(d, "parseVirtioRingCounters")
				r0, r1 := parseVirtioRingCounters(s)
				d.Any("parseVirtioRingCounters.r0", r0)
				d.Any("parseVirtioRingCounters.r1", r1)
			}()
		}
		if only == "" || only == "parseOOMTimestamp" {
			func() {
				defer adxPanicTo(d, "parseOOMTimestamp")
				r0 := parseOOMTimestamp(s)
				d.Any("parseOOMTimestamp.r0", r0)
			}()
		}
		if only == "" || only == "parseOOMEvents" {
			func() {
				defer adxPanicTo(d, "parseOOMEvents")
				r0, r1 := parseOOMEvents(s)
				d.Any("parseOOMEvents.r0", r0)
				d.Any("parseOOMEvents.r1", r1)
			}()
		}
		if only == "" || only == "parseJSONInt" {
			func() {
				defer adxPanicTo(d, "parseJSONInt")
				r0 := parseJSONInt(s)
				d.Any("parseJSONInt.r0", r0)
			}()
		}
		if only == "" || only == "splitVersionTokens" {
			func() {
				defer adxPanicTo(d, "splitVersionTokens")
				r0 := splitVersionTokens(s)
				d.Any("splitVersionTokens.r0", r0)
			}()
		}
		if only == "" || only == "parseLdconfigCache" {
			func() {
				defer adxPanicTo(d, "parseLdconfigCache")
				r0 := parseLdconfigCache(s)
				d.Any("parseLdconfigCache.r0", r0)
			}()
		}
		if only == "" || only == "parseReadelfNeeded" {
			func() {
				defer adxPanicTo(d, "parseReadelfNeeded")
				r0 := parseReadelfNeeded(s)
				d.Any("parseReadelfNeeded.r0", r0)
			}()
		}
		if only == "" || only == "parseProcStat" {
			func() {
				defer adxPanicTo(d, "parseProcStat")
				r0, r1, r2, r3 := parseProcStat(in)
				d.Any("parseProcStat.r0", r0)
				d.Any("parseProcStat.r1", r1)
				d.Any("parseProcStat.r2", r2)
				d.Err("parseProcStat.r3", r3)
			}()
		}
		if only == "" || only == "parsePVEManagerVersion" {
			func() {
				defer adxPanicTo(d, "parsePVEManagerVersion")
				r0 := parsePVEManagerVersion(s)
				d.Any("parsePVEManagerVersion.r0", r0)
			}()
		}
		if only == "" || only == "parseVzdumpVMID" {
			func() {
				defer adxPanicTo(d, "parseVzdumpVMID")
				r0, r1 := parseVzdumpVMID(s)
				d.Any("parseVzdumpVMID.r0", r0)
				d.Any("parseVzdumpVMID.r1", r1)
			}()
		}
		if only == "" || only == "parseSTPState" {
			func() {
				defer adxPanicTo(d, "parseSTPState")
				r0 := parseSTPState(s)
				d.Any("parseSTPState.r0", r0)
			}()
		}
		if only == "" || only == "parseMDArrayCounts" {
			func() {
				defer adxPanicTo(d, "parseMDArrayCounts")
				r0, r1, r2 := parseMDArrayCounts(s)
				d.Any("parseMDArrayCounts.r0", r0)
				d.Any("parseMDArrayCounts.r1", r1)
				d.Any("parseMDArrayCounts.r2", r2)
			}()
		}
		if only == "" || only == "parseMDStatHeader" {
			func() {
				defer adxPanicTo(d, "parseMDStatHeader")
				r0 := parseMDStatHeader(s)
				d.Any("parseMDStatHeader.r0", r0)
			}()
		}
		if only == "" || only == "parseRecoveryPct" {
			func() {
				defer adxPanicTo(d, "parseRecoveryPct")
				r0 := parseRecoveryPct(s)
				d.Any("parseRecoveryPct.r0", r0)
			}()
		}
		if only == "" || only == "parseRedisInfo" {
			func() {
				defer adxPanicTo(d, "parseRedisInfo")
				r0 := parseRedisInfo(s)
				d.Any("parseRedisInfo.r0", r0)
			}()
		}
		if only == "" || only == "parseSSHDuration" {
			func() {
				defer adxPanicTo(d, "parseSSHDuration")
				r0 := parseSSHDuration(s)
				d.Any("parseSSHDuration.r0", r0)
			}()
		}
		if only == "" || only == "parsePAMFailureLine" {
			func() {
				defer adxPanicTo(d, "parsePAMFailureLine")
				r0, r1 := parsePAMFailureLine(s)
				d.Any("parsePAMFailureLine.r0", r0)
				d.Any("parsePAMFailureLine.r1", r1)
			}()
		}
		if only == "" || only == "parseSemanagePortRanges" {
			func() {
				defer adxPanicTo(d, "parseSemanagePortRanges")
				r0 := parseSemanagePortRanges(s)
				d.Any("parseSemanagePortRanges.r0", r0)
			}()
		}
		if only == "" || only == "parsePortRangeToken" {
			func() {
				defer adxPanicTo(d, "parsePortRangeToken")
				r0, r1, r2 := parsePortRangeToken(s)
				d.Any("parsePortRangeToken.r0", r0)
				d.Any("parsePortRangeToken.r1", r1)
				d.Any("parsePortRangeToken.r2", r2)
			}()
		}
		if only == "" || only == "parseFcontextRules" {
			func() {
				defer adxPanicTo(d, "parseFcontextRules")
				r0 := parseFcontextRules(s)
				d.Any("parseFcontextRules.r0", r0)
			}()
		}
		if only == "" || only == "parseSUSEExpiry" {
			func() {
				defer adxPanicTo(d, "parseSUSEExpiry")
				r0, r1 := parseSUSEExpiry(s)
				d.Any("parseSUSEExpiry.r0", r0)
				d.Any("parseSUSEExpiry.r1", r1)
			}()
		}
		if only == "" || only == "parseFailedUnits" {
			func() {
				defer adxPanicTo(d, "parseFailedUnits")
				r0 := parseFailedUnits(s)
				d.Any("parseFailedUnits.r0", r0)
			}()
		}
		if only == "" || only == "parseJournalLines" {
			func() {
				defer adxPanicTo(d, "parseJournalLines")
				r0 := parseJournalLines(s)
				d.Any("parseJournalLines.r0", r0)
			}()
		}
		if only == "" || only == "parseNeedsDaemonReload" {
			func() {
				defer adxPanicTo(d, "parseNeedsDaemonReload")
				r0 := parseNeedsDaemonReload(s)
				d.Any("parseNeedsDaemonReload.r0", r0)
			}()
		}
		if only == "" || only == "parseMaskedUnits" {
			func() {
				defer adxPanicTo(d, "parseMaskedUnits")
				r0 := parseMaskedUnits(s)
				d.Any("parseMaskedUnits.r0", r0)
			}()
		}
		if only == "" || only == "parseDurationMs" {
			func() {
				defer adxPanicTo(d, "parseDurationMs")
				r0 := parseDurationMs(s)
				d.Any("parseDurationMs.r0", r0)
			}()
		}
		if only == "" || only == "parseIdleSec" {
			func() {
				defer adxPanicTo(d, "parseIdleSec")
				r0 := parseIdleSec(s)
				d.Any("parseIdleSec.r0", r0)
			}()
		}
		if only == "" || only == "parseFloatSimple" {
			func() {
				defer adxPanicTo(d, "parseFloatSimple")
				r0 := parseFloatSimple(s)
				d.Any("parseFloatSimple.r0", r0)
			}()
		}
		if only == "" || only == "parseMiB" {
			func() {
				defer adxPanicTo(d, "parseMiB")
				r0 := parseMiB(s)
				d.Any("parseMiB.r0", r0)
			}()
		}
		if only == "" || only == "parseSnapperDate" {
			func() {
				defer adxPanicTo(d, "parseSnapperDate")
				r0 := parseSnapperDate(s)
				d.Any("parseSnapperDate.r0", r0)
			}()
		}
		if only == "" || only == "parseSteamOSChannel" {
			func() {
				defer adxPanicTo(d, "parseSteamOSChannel")
				r0, r1 := parseSteamOSChannel(s)
				d.Any("parseSteamOSChannel.r0", r0)
				d.Any("parseSteamOSChannel.r1", r1)
			}()
		}
		if only == "" || only == "parseSecureBootVar" {
			func() {
				defer adxPanicTo(d, "parseSecureBootVar")
				r0, r1 := parseSecureBootVar(in)
				d.Any("parseSecureBootVar.r0", r0)
				d.Any("parseSecureBootVar.r1", r1)
			}()
		}
		if only == "" || only == "parseSSSockets" {
			func() {
				defer adxPanicTo(d, "parseSSSockets")
				r0 := parseSSSockets(s)
				d.Any("parseSSSockets.r0", r0)
			}()
		}
		if only == "" || only == "parseDefaultGateway" {
			func() {
				defer adxPanicTo(d, "parseDefaultGateway")
				r0 := parseDefaultGateway(s)
				d.Any("parseDefaultGateway.r0", r0)
			}()
		}
		if only == "" || only == "parseMountPointSet" {
			func() {
				defer adxPanicTo(d, "parseMountPointSet")
				r0 := parseMountPointSet(s)
				d.Any("parseMountPointSet.r0", r0)
			}()
		}
		if only == "" || only == "parseIwDev" {
			func() {
				defer adxPanicTo(d, "parseIwDev")
				r0 := parseIwDev(s)
				d.Any("parseIwDev.r0", r0)
			}()
		}
		if only == "" || only == "parseIwChannelLine" {
			func() {
				defer adxPanicTo(d, "parseIwChannelLine")
				r0, r1, r2 := parseIwChannelLine(s)
				d.Any("parseIwChannelLine.r0", r0)
				d.Any("parseIwChannelLine.r1", r1)
				d.Any("parseIwChannelLine.r2", r2)
			}()
		}
		if only == "" || only == "parseIwLinkSignal" {
			func() {
				defer adxPanicTo(d, "parseIwLinkSignal")
				r0, r1 := parseIwLinkSignal(s)
				d.Any("parseIwLinkSignal.r0", r0)
				d.Any("parseIwLinkSignal.r1", r1)
			}()
		}
		if only == "" || only == "parseAnalyzeTime" {
			func() {
				defer adxPanicTo(d, "parseAnalyzeTime")
				r0 := parseAnalyzeTime(s)
				d.Any("parseAnalyzeTime.r0", r0)
			}()
		}
		if only == "" || only == "parseBlameTime" {
			func() {
				defer adxPanicTo(d, "parseBlameTime")
				r0 := parseBlameTime(s)
				d.Any("parseBlameTime.r0", r0)
			}()
		}
		if only == "" || only == "parseJournalLine" {
			func() {
				defer adxPanicTo(d, "parseJournalLine")
				r0 := parseJournalLine(s)
				d.Any("parseJournalLine.r0", r0)
			}()
		}
		if only == "" || only == "stripServiceSuffix" {
			func() {
				defer adxPanicTo(d, "stripServiceSuffix")
				r0 := stripServiceSuffix(s)
				d.Any("stripServiceSuffix.r0", r0)
			}()
		}
		if only == "" || only == "extractKernelSubsystem" {
			func() {
				defer adxPanicTo(d, "extractKernelSubsystem")
				r0 := extractKernelSubsystem(s)
				d.Any("extractKernelSubsystem.r0", r0)
			}()
		}
		if only == "" || only == "parseVLANConfig" {
			func() {
				defer adxPanicTo(d, "parseVLANConfig")
				r0 := parseVLANConfig(s)
				d.Any("parseVLANConfig.r0", r0)
			}()
		}
		if only == "" || only == "parseVMXNETStats" {
			func() {
				defer adxPanicTo(d, "parseVMXNETStats")
				r0 := parseVMXNETStats(s)
				d.Any("parseVMXNETStats.r0", r0)
			}()
		}
		if only == "" || only == "parseLeadingInt" {
			func() {
				defer adxPanicTo(d, "parseLeadingInt")
				r0, r1 := parseLeadingInt(s)
				d.Any("parseLeadingInt.r0", r0)
				d.Any("parseLeadingInt.r1", r1)
			}()
		}
		if only == "" || only == "parseZpoolList" {
			func() {
				defer adxPanicTo(d, "parseZpoolList")
				r0 := parseZpoolList(s)
				d.Any("parseZpoolList.r0", r0)
			}()
		}
		if only == "" || only == "parseZFSVdevErrorLine" {
			func() {
				defer adxPanicTo(d, "parseZFSVdevErrorLine")
				r0, r1, r2, r3 := parseZFSVdevErrorLine(s)
				d.Any("parseZFSVdevErrorLine.r0", r0)
				d.Any("parseZFSVdevErrorLine.r1", r1)
				d.Any("parseZFSVdevErrorLine.r2", r2)
				d.Any("parseZFSVdevErrorLine.r3", r3)
			}()
		}
		if only == "" || only == "parseZFSCount" {
			func() {
				defer adxPanicTo(d, "parseZFSCount")
				r0, r1 := parseZFSCount(s)
				d.Any("parseZFSCount.r0", r0)
				d.Any("parseZFSCount.r1", r1)
			}()
		}
		if only == "" || only == "parseScrubAge" {
			func() {
				defer adxPanicTo(d, "parseScrubAge")
				r0 := parseScrubAge(s)
				d.Any("parseScrubAge.r0", r0)
			}()
		}
		if only == "" || only == "parseScrubErrors" {
			func() {
				defer adxPanicTo(d, "parseScrubErrors")
				r0 := parseScrubErrors(s)
				d.Any("parseScrubErrors.r0", r0)
			}()
		}
		if only == "" || only == "parseZFSInt" {
			func() {
				defer adxPanicTo(d, "parseZFSInt")
				r0 := parseZFSInt(s)
				d.Any("parseZFSInt.r0", r0)
			}()
		}
		if only == "" || only == "parseZFSSize" {
			func() {
				defer adxPanicTo(d, "parseZFSSize")
				r0 := parseZFSSize(s)
				d.Any("parseZFSSize.r0", r0)
			}()
		}
	})
}
