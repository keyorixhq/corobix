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
	AdxRegister("dd-darwin-all", func(tb testing.TB) [][]byte { return nil }, func(in []byte, d *AdxD) {
		if len(in) > 65536 {
			d.Str("skip", "size")
			return
		}
		s := string(in)
		_ = s
		only := adxOnly()
		if only == "" || only == "parseIORegKV" {
			func() {
				defer adxPanicTo(d, "parseIORegKV")
				r0 := parseIORegKV(s)
				d.Any("parseIORegKV.r0", r0)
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
		if only == "" || only == "parseDarwinSize" {
			func() {
				defer adxPanicTo(d, "parseDarwinSize")
				r0 := parseDarwinSize(s)
				d.Any("parseDarwinSize.r0", r0)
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
		if only == "" || only == "parseLaunchctlList" {
			func() {
				defer adxPanicTo(d, "parseLaunchctlList")
				r0, r1, r2 := parseLaunchctlList(s)
				d.Any("parseLaunchctlList.r0", r0)
				d.Any("parseLaunchctlList.r1", r1)
				d.Any("parseLaunchctlList.r2", r2)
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
