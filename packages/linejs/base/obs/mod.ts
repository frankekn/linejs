import { Buffer } from "node:buffer";
import { type BaseClient, InternalError } from "../core/mod.ts";
import { markNeverDispatched } from "../core/utils/error.ts";
import { chunkDigests } from "../e2ee/mod.ts";
import { MimeType } from "./mime.ts";
import crypto from "node:crypto";
import type { Message } from "@frankekn/linejs-types";
import { writeStruct } from "../thrift/readwrite/write.ts";
// @ts-types="thrift-types"
import * as thrift from "thrift";
import { abortable } from "../core/utils/abort.ts";

export type ObjType = "image" | "gif" | "video" | "audio" | "file";

const OBS_ERROR_BODY_LIMIT = 8 * 1024;
const OBS_ERROR_BODY_TIMEOUT_MS = 2_000;
const OBS_RESTRICTION_CODE = /\b(ABUSE_BLOCK|BANNED|EXCESSIVE_ACCESS)\b/;
const OBS_EXACT_RESTRICTION_CODE = /^(ABUSE_BLOCK|BANNED|EXCESSIVE_ACCESS)$/;
const OBS_MAX_CODE_LEN = 16;
const OBS_WS_CHAR = /\s/;
const OBS_IRI_HOST_CHAR = /[\p{L}\p{N}\p{M}]/u;

function isJsonWs(ch: string): boolean {
	return ch === " " || ch === "\t" || ch === "\n" || ch === "\r";
}

function isPlainBoundary(ch: string, code: number): boolean {
	return (
		ch === " " ||
		ch === "\t" ||
		ch === "\n" ||
		ch === "\r" ||
		ch === "\f" ||
		ch === "\v" ||
		ch === "<" ||
		ch === ">" ||
		ch === '"' ||
		(code >= 0xa0 && OBS_WS_CHAR.test(ch))
	);
}

function isAlphaCode(code: number): boolean {
	return (code >= 0x41 && code <= 0x5a) || (code >= 0x61 && code <= 0x7a);
}

function isAttrFirstCode(code: number): boolean {
	return isAlphaCode(code) || code === 0x5f;
}

function isHtmlAttrRestCode(code: number): boolean {
	return isWordCode(code) || code === 0x2d || code === 0x3a;
}

function isSchemeRestCode(code: number): boolean {
	return (
		isAlphaCode(code) ||
		isAsciiDigit(code) ||
		code === 0x2b ||
		code === 0x2d ||
		code === 0x2e
	);
}

function isNetpathHostLabelCp(cp: number): boolean {
	return (
		isWordCode(cp) ||
		cp === 0x7e ||
		cp === 0x25 ||
		cp === 0x2d ||
		(cp >= 0x80 && OBS_IRI_HOST_CHAR.test(String.fromCodePoint(cp)))
	);
}

function isNetpathUserinfoCp(cp: number): boolean {
	return (
		isNetpathHostLabelCp(cp) ||
		cp === 0x2e ||
		cp === 0x3a ||
		cp === 0x2b ||
		cp === 0x24
	);
}

function isUnquotedHostCp(cp: number): boolean {
	return isNetpathHostLabelCp(cp) || cp === 0x2e || cp === 0x3a;
}

function matchSchemePrefix(seg: string, start: number): number {
	if (start >= seg.length) return -1;
	if (start > 0 && isSchemeRestCode(seg.charCodeAt(start - 1))) return -1;
	if (!isAlphaCode(seg.charCodeAt(start))) return -1;
	let i = start + 1;
	while (i < seg.length && isSchemeRestCode(seg.charCodeAt(i))) i++;
	if (
		i + 2 < seg.length &&
		seg[i] === ":" &&
		seg[i + 1] === "/" &&
		seg[i + 2] === "/"
	) {
		return i + 3;
	}
	return -1;
}

function matchPendingSchemeAtEnd(seg: string, start: number): boolean {
	if (start >= seg.length) return false;
	if (start > 0 && isSchemeRestCode(seg.charCodeAt(start - 1))) return false;
	if (!isAlphaCode(seg.charCodeAt(start))) return false;
	let i = start + 1;
	while (i < seg.length && isSchemeRestCode(seg.charCodeAt(i))) i++;
	return (
		(i + 1 === seg.length && seg[i] === ":") ||
		(i + 2 === seg.length && seg[i] === ":" && seg[i + 1] === "/")
	);
}

type PendingNetpathKind =
	| "none"
	| "host"
	| "userinfo"
	| "after_at"
	| "post_at_host"
	| "ipv6_addr"
	| "ipv6_zone";

type UnquotedUrlHostKind = "none" | "pre_at" | "post_at";

type NetpathPending = {
	kind: "pending";
	state: Exclude<PendingNetpathKind, "none">;
	hasFallbackHost: boolean;
	sawUserinfoOnly: boolean;
	atIndex: number;
	bracketIndex: number;
	hasZoneChar: boolean;
};

type NetpathMatch =
	| { kind: "none" }
	| NetpathPending
	| { kind: "url_full"; bodyStart: number }
	| { kind: "url_host"; end: number; allowAt: boolean };

function isPendingNetpathStayCp(
	state: Exclude<PendingNetpathKind, "none">,
	ch: string,
	cp: number,
): boolean {
	if (state === "host" || state === "post_at_host") {
		return isNetpathHostLabelCp(cp);
	}
	if (state === "userinfo") return isNetpathUserinfoCp(cp);
	if (state === "after_at") return false;
	if (state === "ipv6_addr") {
		return ch === ":" || ch === "." || (cp <= 0xffff && isHexDigit(cp));
	}
	return (
		ch === "." ||
		ch === "-" ||
		ch === "~" ||
		ch === "%" ||
		(cp <= 0xffff && isWordCode(cp))
	);
}

function scanUrlHostTail(
	seg: string,
	start: number,
	allowAt: boolean,
): NetpathMatch {
	let i = start;
	while (i < seg.length) {
		const ch = seg[i];
		if (ch === "/" || ch === "?" || ch === "#") {
			return { kind: "url_full", bodyStart: i + 1 };
		}
		const cp = seg.codePointAt(i) ?? 0;
		if (!isUnquotedHostCp(cp)) break;
		i += cp > 0xffff ? 2 : 1;
	}
	return { kind: "url_host", end: i, allowAt };
}

function matchIpv6NetpathHost(
	seg: string,
	bracketPos: number,
	hasFallbackHost = false,
	sawUserinfoOnly = false,
	atIndex = -1,
): NetpathMatch {
	let i = bracketPos + 1;
	let sawColon = false;
	let inZone = false;
	let hasZoneChar = false;
	while (i < seg.length) {
		const ch = seg[i];
		const code = seg.charCodeAt(i);
		if (ch === "]") {
			if (!sawColon || (inZone && !hasZoneChar)) return { kind: "none" };
			return scanUrlHostTail(seg, i + 1, false);
		}
		if (inZone) {
			if (
				!isWordCode(code) &&
				ch !== "." &&
				ch !== "-" &&
				ch !== "~" &&
				ch !== "%"
			) {
				return { kind: "none" };
			}
			hasZoneChar = true;
		} else if (ch === ":") {
			sawColon = true;
		} else if (ch === "%") {
			if (!sawColon) return { kind: "none" };
			inZone = true;
		} else if (!isHexDigit(code) && ch !== ".") {
			return { kind: "none" };
		}
		i++;
	}
	return {
		kind: "pending",
		state: inZone ? "ipv6_zone" : "ipv6_addr",
		hasFallbackHost,
		sawUserinfoOnly,
		atIndex,
		bracketIndex: bracketPos,
		hasZoneChar,
	};
}

function matchNetpathHost(
	seg: string,
	start: number,
	finalCheck: boolean,
): NetpathMatch {
	if (
		start + 1 >= seg.length ||
		seg[start] !== "/" ||
		seg[start + 1] !== "/"
	) {
		return { kind: "none" };
	}
	const i = start + 2;
	if (i >= seg.length) {
		return {
			kind: "pending",
			state: "host",
			hasFallbackHost: false,
			sawUserinfoOnly: false,
			atIndex: -1,
			bracketIndex: -1,
			hasZoneChar: false,
		};
	}
	if (seg[i] === "[") {
		return matchIpv6NetpathHost(seg, i);
	}
	let hasHostLabel = false;
	let firstHostSep = -1;
	let sawUserinfoOnly = false;
	let hostEndBeforeUserinfoOnly = -1;
	let u = i;
	while (u < seg.length) {
		const cp = seg.codePointAt(u) ?? 0;
		if (!isNetpathUserinfoCp(cp)) break;
		if (cp === 0x2b || cp === 0x24) {
			sawUserinfoOnly = true;
			if (firstHostSep !== -1 && hostEndBeforeUserinfoOnly === -1) {
				hostEndBeforeUserinfoOnly = u;
			}
		} else if (cp === 0x2e || cp === 0x3a) {
			if (!sawUserinfoOnly) {
				if (hasHostLabel) {
					if (firstHostSep === -1) firstHostSep = u;
				} else {
					sawUserinfoOnly = true;
				}
			}
		} else if (!sawUserinfoOnly && firstHostSep === -1) {
			hasHostLabel = true;
		}
		u += cp > 0xffff ? 2 : 1;
	}
	const fallbackHost = (): NetpathMatch => {
		if (firstHostSep !== -1) {
			const end = hostEndBeforeUserinfoOnly !== -1
				? hostEndBeforeUserinfoOnly
				: u;
			return {
				kind: "url_host",
				end,
				allowAt: hostEndBeforeUserinfoOnly === -1,
			};
		}
		return { kind: "none" };
	};
	if (u >= seg.length) {
		if (sawUserinfoOnly) {
			return finalCheck ? fallbackHost() : {
				kind: "pending",
				state: "userinfo",
				hasFallbackHost: firstHostSep !== -1,
				sawUserinfoOnly: true,
				atIndex: -1,
				bracketIndex: -1,
				hasZoneChar: false,
			};
		}
		if (firstHostSep !== -1) {
			return { kind: "url_host", end: seg.length, allowAt: true };
		}
		if (hasHostLabel) {
			return {
				kind: "pending",
				state: "host",
				hasFallbackHost: false,
				sawUserinfoOnly: false,
				atIndex: -1,
				bracketIndex: -1,
				hasZoneChar: false,
			};
		}
		return { kind: "none" };
	}
	if (seg[u] === "@") {
		const hostStart = u + 1;
		if (hostStart >= seg.length) {
			return finalCheck ? fallbackHost() : {
				kind: "pending",
				state: "after_at",
				hasFallbackHost: firstHostSep !== -1,
				sawUserinfoOnly,
				atIndex: u,
				bracketIndex: -1,
				hasZoneChar: false,
			};
		}
		if (seg[hostStart] === "[") {
			const ipv6 = matchIpv6NetpathHost(
				seg,
				hostStart,
				firstHostSep !== -1,
				sawUserinfoOnly,
				u,
			);
			if (ipv6.kind === "pending" && finalCheck) return fallbackHost();
			return ipv6.kind !== "none" ? ipv6 : fallbackHost();
		}
		let h = hostStart;
		let hasPostHost = false;
		while (h < seg.length) {
			const cp = seg.codePointAt(h) ?? 0;
			if (!isNetpathHostLabelCp(cp)) break;
			hasPostHost = true;
			h += cp > 0xffff ? 2 : 1;
		}
		if (!hasPostHost) return fallbackHost();
		if (h >= seg.length) {
			return finalCheck ? fallbackHost() : {
				kind: "pending",
				state: "post_at_host",
				hasFallbackHost: firstHostSep !== -1,
				sawUserinfoOnly,
				atIndex: u,
				bracketIndex: -1,
				hasZoneChar: false,
			};
		}
		const hch = seg[h];
		if (hch === "/" || hch === "?" || hch === "#") {
			return { kind: "url_full", bodyStart: h + 1 };
		}
		if (hch === "." || hch === ":") {
			return scanUrlHostTail(seg, h + 1, false);
		}
		return fallbackHost();
	}
	if (seg[u] === "/" || seg[u] === "?" || seg[u] === "#") {
		if (!sawUserinfoOnly && hasHostLabel) {
			return { kind: "url_full", bodyStart: u + 1 };
		}
		return fallbackHost();
	}
	return fallbackHost();
}

function compactPendingNetpath(
	seg: string,
	netpathStart: number,
	np: NetpathPending,
	prefix: string,
): string | undefined {
	if (seg.length - netpathStart <= 64) return undefined;
	const lastChar = seg[seg.length - 1];
	let tailWordStart = seg.length;
	while (
		tailWordStart > netpathStart &&
		seg.charCodeAt(tailWordStart - 1) <= 0x7f &&
		isWordCode(seg.charCodeAt(tailWordStart - 1))
	) {
		tailWordStart--;
	}
	const hasLongTailWord = seg.length - tailWordStart > OBS_MAX_CODE_LEN;
	const compactable = np.state === "after_at" ||
		hasLongTailWord ||
		((np.state === "host" || np.state === "post_at_host") &&
			(lastChar === "-" || lastChar === "~" || lastChar === "%")) ||
		(np.state === "userinfo" &&
			(lastChar === "+" ||
				lastChar === "$" ||
				lastChar === "-" ||
				lastChar === "~" ||
				lastChar === "%")) ||
		(np.state === "ipv6_zone" &&
			np.hasZoneChar &&
			(lastChar === "." ||
				lastChar === "-" ||
				lastChar === "~" ||
				lastChar === "%"));
	if (!compactable) return undefined;
	const startsWithBareClose = prefix.length === 2 &&
		prefix[0] === "'" &&
		classifyBareTokenClosingHere(seg, netpathStart + 2, false) === "close";
	const prevCodePointAt = (idx: number, minIdx: number): string => {
		const lastUnit = seg.charCodeAt(idx - 1);
		if (
			lastUnit >= 0xdc00 &&
			lastUnit <= 0xdfff &&
			idx - 2 >= minIdx
		) {
			const hiUnit = seg.charCodeAt(idx - 2);
			if (hiUnit >= 0xd800 && hiUnit <= 0xdbff) {
				return seg.slice(idx - 2, idx);
			}
		}
		return seg[idx - 1];
	};
	const extractPreCode = (preEnd: number): string | undefined =>
		OBS_RESTRICTION_CODE.exec(
			scrubPlainUrls(seg.slice(netpathStart, preEnd), true, false, false)
				.scrubbed,
		)?.[1];
	const analyzeSchemeBoundary = (
		slice: string,
		code: string | undefined,
	): { codeSurvives: boolean; canStartTrailingScheme: boolean } => {
		const { scrubbed: probed, unquotedUrlToEnd } = scrubPlainUrls(
			slice + "://x",
			true,
			false,
			false,
		);
		return {
			codeSurvives: code !== undefined &&
				OBS_RESTRICTION_CODE.exec(probed)?.[1] === code,
			canStartTrailingScheme: unquotedUrlToEnd,
		};
	};
	const makeLongWordRep = (canStartTrailingScheme: boolean): string =>
		seg.endsWith("_")
			? "1".repeat(OBS_MAX_CODE_LEN) + "_"
			: (canStartTrailingScheme ? "a" : "1").repeat(OBS_MAX_CODE_LEN + 1);
	const schemeSlice = np.state === "host"
		? seg.slice(netpathStart + 2)
		: seg.slice(netpathStart);
	const buildPreAt = (
		preEnd: number,
		withAt: boolean,
		preCodeOverride?: string,
		preBoundary?: { codeSurvives: boolean; canStartTrailingScheme: boolean },
	): string => {
		const preCode = preBoundary ? preCodeOverride : extractPreCode(preEnd);
		if (withAt) {
			if (np.hasFallbackHost) {
				if (np.sawUserinfoOnly) {
					return "a.a+" + (preCode ? preCode + "+" : "") + "@";
				}
				return "a.a@";
			}
			if (np.sawUserinfoOnly) {
				if (startsWithBareClose && preCode) return preCode + "-+@";
				if (preCode) return "a+" + preCode + "+@";
				return "+@";
			}
			if (startsWithBareClose && preCode) return preCode + "-@";
			if (preCode) return "a-" + preCode + "@";
			return "a@";
		}
		const { codeSurvives, canStartTrailingScheme } = preBoundary ??
			analyzeSchemeBoundary(schemeSlice, preCode);
		const tailHead = canStartTrailingScheme ? "a" : "1";
		if (np.hasFallbackHost) {
			if (np.sawUserinfoOnly) {
				return preCode
					? "a.a+~" + preCode + (codeSurvives ? "~" : "+") + tailHead
					: "a.a+~" + tailHead;
			}
			return "a.a";
		}
		if (np.sawUserinfoOnly) {
			if (startsWithBareClose && preCode) {
				return preCode + "-+" + (codeSurvives ? "~" : "") + tailHead;
			}
			if (preCode) {
				return "a+" + preCode + "+" + (codeSurvives ? "~" : "") + tailHead;
			}
			return "+~" + tailHead;
		}
		if (startsWithBareClose && preCode) {
			return preCode + "-" + (codeSurvives ? "~" : "") + tailHead;
		}
		if (preCode) {
			return "a-" + preCode + (codeSurvives ? "~" : "-") + tailHead;
		}
		return tailHead;
	};
	const buildSectionTail = (sectionStart: number): string => {
		if (!hasLongTailWord) {
			const code = OBS_RESTRICTION_CODE.exec(seg.slice(sectionStart))?.[1];
			const { codeSurvives, canStartTrailingScheme } = analyzeSchemeBoundary(
				seg.slice(sectionStart),
				code,
			);
			const tailHead = canStartTrailingScheme ? "a" : "1";
			return (code ? "a-" + code + (codeSurvives ? "~" : "-") : "") +
				tailHead +
				lastChar;
		}
		if (tailWordStart <= sectionStart) {
			const { canStartTrailingScheme } = analyzeSchemeBoundary(
				seg.slice(sectionStart),
				undefined,
			);
			return makeLongWordRep(canStartTrailingScheme);
		}
		const code = OBS_RESTRICTION_CODE.exec(
			seg.slice(sectionStart, tailWordStart),
		)?.[1];
		const sep = prevCodePointAt(tailWordStart, sectionStart);
		const { codeSurvives, canStartTrailingScheme } = analyzeSchemeBoundary(
			seg.slice(sectionStart),
			code,
		);
		const tailHead = canStartTrailingScheme ? "a" : "1";
		const tailSep = codeSurvives ? "~" : "-";
		return (code ? "a-" + code + tailSep : "") +
			tailHead +
			sep +
			makeLongWordRep(canStartTrailingScheme);
	};
	if (np.state === "after_at") {
		return prefix + "//" + buildPreAt(np.atIndex, true);
	}
	if (np.state === "host" || np.state === "userinfo") {
		if (!hasLongTailWord) {
			return prefix + "//" + buildPreAt(seg.length, false) + lastChar;
		}
		if (tailWordStart <= netpathStart + 2) {
			const { canStartTrailingScheme } = analyzeSchemeBoundary(
				schemeSlice,
				undefined,
			);
			return prefix + "//" + makeLongWordRep(canStartTrailingScheme);
		}
		const preCode = extractPreCode(tailWordStart);
		const boundary = analyzeSchemeBoundary(schemeSlice, preCode);
		const pre = buildPreAt(tailWordStart, false, preCode, boundary);
		const sep = prevCodePointAt(tailWordStart, netpathStart + 2);
		const needSep = sep.length === 1 && pre.endsWith(sep) ? "" : sep;
		return prefix + "//" + pre + needSep +
			makeLongWordRep(boundary.canStartTrailingScheme);
	}
	if (np.state === "post_at_host") {
		return (
			prefix +
			"//" +
			buildPreAt(np.atIndex, true) +
			buildSectionTail(np.atIndex + 1)
		);
	}
	const preBracket = np.atIndex !== -1 ? buildPreAt(np.atIndex, true) : "";
	const zoneStart = seg.indexOf("%", np.bracketIndex + 1) + 1;
	return prefix + "//" + preBracket + "[::%" + buildSectionTail(zoneStart);
}

function isAssignmentKeyCp(cp: number): boolean {
	return (
		isWordCode(cp) ||
		cp === 0x24 || // $
		cp === 0x2d || // -
		cp === 0x2e || // .
		(cp >= 0x80 && OBS_IRI_HOST_CHAR.test(String.fromCodePoint(cp)))
	);
}

function isAssignmentAt(seg: string, start: number): boolean {
	if (start >= seg.length) return false;
	const firstCp = seg.codePointAt(start) ?? 0;
	if (firstCp === 0x2d || firstCp === 0x2e || !isAssignmentKeyCp(firstCp)) {
		return false;
	}
	let i = start + (firstCp > 0xffff ? 2 : 1);
	while (i < seg.length) {
		const cp = seg.codePointAt(i) ?? 0;
		if (!isAssignmentKeyCp(cp)) break;
		i += cp > 0xffff ? 2 : 1;
	}
	return i < seg.length && (seg[i] === "=" || seg[i] === ":");
}

type HtmlAttrCloseDecision =
	| "close"
	| "tentative_name"
	| "tentative_head"
	| "tentative_val"
	| "reject";

type BareTokenCloseDecision = "close" | "tentative" | "reject";

type TentativeSqKind =
	| "none"
	| "quote_end"
	| "bare_word"
	| "bare_assign_key"
	| "bare_tail"
	| "html_name"
	| "html_val"
	| "netpath"
	| "netpath_userinfo"
	| "netpath_after_at"
	| "netpath_post_at_host"
	| "netpath_ipv6_addr"
	| "netpath_ipv6_zone"
	| "netpath_host_at";

function classifyUnquotedHtmlAttrValueToEnd(
	seg: string,
	start: number,
	finalCheck: boolean,
): HtmlAttrCloseDecision {
	if (start >= seg.length) return "tentative_head";
	if (seg[start] === "/") return "reject";
	for (let i = start; i < seg.length; i++) {
		const ch = seg[i];
		if (ch === "'" || ch === "=" || ch === "`") {
			return "reject";
		}
		if (ch === "/" && i !== seg.length - 1) {
			return "reject";
		}
	}
	return finalCheck ? "close" : "tentative_val";
}

function classifyHtmlAttrAt(
	seg: string,
	start: number,
	finalCheck: boolean,
): HtmlAttrCloseDecision {
	if (start >= seg.length) return "tentative_head";
	if (!isAttrFirstCode(seg.charCodeAt(start))) {
		return "reject";
	}
	let i = start + 1;
	while (i < seg.length && isHtmlAttrRestCode(seg.charCodeAt(i))) i++;
	if (i >= seg.length) return "tentative_name";
	if (seg[i] !== "=") return "reject";
	const valStart = i + 1;
	if (valStart >= seg.length) return "tentative_head";
	if (seg[valStart] === "'") return "close";
	return classifyUnquotedHtmlAttrValueToEnd(seg, valStart, finalCheck);
}

function classifyBareTokenClosingHere(
	seg: string,
	start: number,
	finalCheck: boolean,
	allowTrailingSlash = false,
): BareTokenCloseDecision {
	let i = start;
	while (i < seg.length) {
		const ch = seg[i];
		if (
			ch === "!" ||
			ch === "." ||
			ch === "?" ||
			ch === "#" ||
			ch === "/" ||
			ch === "-"
		) {
			if (
				i > start &&
				i - start <= OBS_MAX_CODE_LEN &&
				isAllowlistedCode(seg.slice(start, i))
			) {
				return "close";
			}
			if (ch === "/") {
				if (i + 1 === seg.length) {
					if (i === start) return "tentative";
					if (allowTrailingSlash) {
						return finalCheck ? "close" : "tentative";
					}
				}
				return "reject";
			}
		} else if (ch === "'" || ch === "=") {
			return "reject";
		} else if (
			ch === "," ||
			ch === ";" ||
			ch === "}" ||
			ch === "]" ||
			ch === ")" ||
			ch === "|"
		) {
			return i > start ? "close" : "reject";
		}
		i++;
	}
	return finalCheck && i > start ? "close" : "tentative";
}

function classifyTentativeBareKind(
	seg: string,
	start: number,
): TentativeSqKind {
	if (start >= seg.length) return "quote_end";
	if (seg[start] === "/" && start + 1 === seg.length) return "quote_end";
	let allWord = seg.length - start <= OBS_MAX_CODE_LEN;
	let allAssignKey = true;
	let i = start;
	while (i < seg.length) {
		const cp = seg.codePointAt(i) ?? 0;
		if (cp > 0xffff || !isWordCode(cp)) {
			allWord = false;
		}
		if (
			!isAssignmentKeyCp(cp) ||
			(i === start && (cp === 0x2d || cp === 0x2e))
		) {
			allAssignKey = false;
			break;
		}
		i += cp > 0xffff ? 2 : 1;
	}
	if (allWord) return "bare_word";
	return allAssignKey ? "bare_assign_key" : "bare_tail";
}

function isTentativeSqWake(
	kind: TentativeSqKind,
	ch: string,
	cp: number,
): boolean {
	switch (kind) {
		case "none":
			return false;
		case "netpath":
		case "netpath_post_at_host":
			return !isNetpathHostLabelCp(cp);
		case "netpath_userinfo":
			return !isNetpathUserinfoCp(cp);
		case "netpath_after_at":
			return true;
		case "netpath_ipv6_addr":
			return !isPendingNetpathStayCp("ipv6_addr", ch, cp);
		case "netpath_ipv6_zone":
			return !isPendingNetpathStayCp("ipv6_zone", ch, cp);
		case "netpath_host_at":
			return !isNetpathHostLabelCp(cp) && cp !== 0x40;
		case "html_name":
			return cp > 0xffff || !isHtmlAttrRestCode(cp);
		case "quote_end":
		case "bare_word":
			return true;
		case "bare_assign_key":
			return (
				ch === "," ||
				ch === ";" ||
				ch === "}" ||
				ch === "]" ||
				ch === ")" ||
				ch === "|" ||
				ch === "'" ||
				ch === "/" ||
				ch === "=" ||
				ch === ":"
			);
		case "bare_tail":
			return (
				ch === "," ||
				ch === ";" ||
				ch === "}" ||
				ch === "]" ||
				ch === ")" ||
				ch === "|" ||
				ch === "'" ||
				ch === "/" ||
				ch === "="
			);
		case "html_val":
			return ch === "'" || ch === "=" || ch === "`" || ch === "/";
	}
}

type SingleQuotedUrlEnd = {
	closed: boolean;
	permanentClose: boolean;
	end: number;
	firstKeep: number;
	tentativeKind: TentativeSqKind;
	compactKeep: string | undefined;
};

function findSingleQuotedUrlEnd(
	seg: string,
	searchFrom: number,
	finalCheck: boolean,
): SingleQuotedUrlEnd {
	let firstKeep = -1;
	let tentativeKind: TentativeSqKind = "none";
	let compactKeep: string | undefined = undefined;
	let q = seg.indexOf("'", searchFrom);
	while (q !== -1) {
		if (q + 1 === seg.length) {
			return finalCheck
				? {
					closed: true,
					permanentClose: false,
					end: q + 1,
					firstKeep: seg.length,
					tentativeKind: "none",
					compactKeep: undefined,
				}
				: {
					closed: true,
					permanentClose: false,
					end: q + 1,
					firstKeep: firstKeep === -1 ? q : firstKeep,
					tentativeKind: "quote_end",
					compactKeep: undefined,
				};
		}
		const next = seg[q + 1];
		if (
			next === ")" ||
			next === "}" ||
			next === "]" ||
			next === ":" ||
			next === "|"
		) {
			return {
				closed: true,
				permanentClose: true,
				end: q + 1,
				firstKeep: seg.length,
				tentativeKind: "none",
				compactKeep: undefined,
			};
		}
		if (next === "," || next === ";") {
			const k = q + 2;
			if (k >= seg.length) {
				return finalCheck
					? {
						closed: true,
						permanentClose: false,
						end: q + 1,
						firstKeep: seg.length,
						tentativeKind: "none",
						compactKeep: undefined,
					}
					: {
						closed: true,
						permanentClose: false,
						end: q + 1,
						firstKeep: firstKeep === -1 ? q : firstKeep,
						tentativeKind: "quote_end",
						compactKeep: undefined,
					};
			}
			if (
				seg[k] === "'" ||
				seg[k] === "{" ||
				seg[k] === "[" ||
				matchSchemePrefix(seg, k) !== -1 ||
				isAssignmentAt(seg, k)
			) {
				return {
					closed: true,
					permanentClose: true,
					end: q + 1,
					firstKeep: seg.length,
					tentativeKind: "none",
					compactKeep: undefined,
				};
			}
			if (seg[k] === "/" && seg[k + 1] === "/") {
				const np = matchNetpathHost(seg, k, finalCheck);
				if (np.kind === "url_full" || np.kind === "url_host") {
					return {
						closed: true,
						permanentClose: true,
						end: q + 1,
						firstKeep: seg.length,
						tentativeKind: "none",
						compactKeep: undefined,
					};
				}
				if (np.kind === "pending") {
					if (finalCheck) {
						return {
							closed: true,
							permanentClose: false,
							end: q + 1,
							firstKeep: seg.length,
							tentativeKind: "none",
							compactKeep: undefined,
						};
					}
					if (firstKeep === -1) firstKeep = q;
					tentativeKind = np.state === "userinfo"
						? "netpath_userinfo"
						: np.state === "after_at"
						? "netpath_after_at"
						: np.state === "post_at_host"
						? "netpath_post_at_host"
						: np.state === "ipv6_addr"
						? "netpath_ipv6_addr"
						: np.state === "ipv6_zone"
						? "netpath_ipv6_zone"
						: "netpath";
					compactKeep = firstKeep === q
						? compactPendingNetpath(seg, k, np, seg[q] + seg[q + 1])
						: undefined;
					q = seg.indexOf("'", q + 1);
					continue;
				}
				let hostEnd = k + 2;
				while (hostEnd < seg.length) {
					const cp = seg.codePointAt(hostEnd) ?? 0;
					if (!isNetpathHostLabelCp(cp) && cp !== 0x40) break;
					hostEnd += cp > 0xffff ? 2 : 1;
				}
				if (hostEnd > k + 2) {
					if (hostEnd === seg.length) {
						if (!finalCheck) {
							if (firstKeep === -1) firstKeep = q;
							tentativeKind = "netpath_host_at";
							compactKeep = undefined;
							q = seg.indexOf("'", q + 1);
							continue;
						}
					} else if (seg[hostEnd] === "'" || seg[hostEnd] === "=") {
						q = seg.indexOf("'", q + 1);
						continue;
					}
				}
				const afterSlashes = classifyBareTokenClosingHere(
					seg,
					k + 2,
					finalCheck,
				);
				if (afterSlashes === "close") {
					return {
						closed: true,
						permanentClose: !finalCheck,
						end: q + 1,
						firstKeep: seg.length,
						tentativeKind: "none",
						compactKeep: undefined,
					};
				}
				if (afterSlashes === "tentative") {
					if (firstKeep === -1) firstKeep = q;
					tentativeKind = classifyTentativeBareKind(seg, k + 2);
					compactKeep = undefined;
				}
				q = seg.indexOf("'", q + 1);
				continue;
			}
			const bare = classifyBareTokenClosingHere(seg, k, finalCheck, true);
			if (bare === "close") {
				return {
					closed: true,
					permanentClose: !finalCheck,
					end: q + 1,
					firstKeep: seg.length,
					tentativeKind: "none",
					compactKeep: undefined,
				};
			}
			if (bare === "tentative") {
				if (firstKeep === -1) firstKeep = q;
				tentativeKind = classifyTentativeBareKind(seg, k);
				compactKeep = undefined;
			}
		} else {
			const html = classifyHtmlAttrAt(seg, q + 1, finalCheck);
			if (html === "close") {
				return {
					closed: true,
					permanentClose: !finalCheck,
					end: q + 1,
					firstKeep: seg.length,
					tentativeKind: "none",
					compactKeep: undefined,
				};
			}
			if (html === "tentative_name") {
				if (firstKeep === -1) firstKeep = q;
				tentativeKind = "html_name";
				compactKeep = undefined;
			} else if (html === "tentative_head") {
				if (firstKeep === -1) firstKeep = q;
				tentativeKind = "quote_end";
				compactKeep = undefined;
			} else if (html === "tentative_val") {
				if (firstKeep === -1) firstKeep = q;
				tentativeKind = "html_val";
				compactKeep = undefined;
			}
		}
		q = seg.indexOf("'", q + 1);
	}
	return {
		closed: false,
		permanentClose: false,
		end: seg.length,
		firstKeep: firstKeep === -1 ? seg.length : firstKeep,
		tentativeKind,
		compactKeep,
	};
}

function isUnquotedNetpathOpener(prev: string): boolean {
	return (
		prev === "(" ||
		prev === ")" ||
		prev === "[" ||
		prev === "]" ||
		prev === "{" ||
		prev === "}" ||
		prev === "=" ||
		prev === "," ||
		prev === ";" ||
		prev === "|" ||
		prev === "!" ||
		prev === "&" ||
		prev === "?" ||
		prev === "#" ||
		prev === "~" ||
		prev === "*" ||
		prev === "+"
	);
}

type ScrubResult = {
	scrubbed: string;
	unquotedUrlToEnd: boolean;
	endsInUnquotedUrlHost: UnquotedUrlHostKind;
	openSqKeepFrom: number;
	openSqTentativeKind: TentativeSqKind;
	openSqCompactKeep: string | undefined;
	pendingNetpath: PendingNetpathKind;
	compactPendingSeg: string | undefined;
	pendingSchemeState: "none" | "colon" | "colon_slash";
	trimmedPlainTail: string | undefined;
};

function scrubPlainUrls(
	seg: string,
	finalCheck: boolean,
	scrubPendingScheme = !finalCheck,
	closedSqBeforeSeg = false,
): ScrubResult {
	let out = "";
	let lastCut = 0;
	let safeTrimCut = 0;
	let i = 0;
	while (i < seg.length) {
		const ch = seg[i];
		if (ch === "'") {
			const schemeBody = matchSchemePrefix(seg, i + 1);
			if (schemeBody !== -1) {
				if (schemeBody === seg.length) {
					if (!finalCheck) {
						out += seg.slice(lastCut, i) + " ";
						return {
							scrubbed: out,
							unquotedUrlToEnd: false,
							endsInUnquotedUrlHost: "none",
							openSqKeepFrom: -1,
							openSqTentativeKind: "none",
							openSqCompactKeep: undefined,
							pendingNetpath: "none",
							compactPendingSeg: undefined,
							pendingSchemeState: "none",
							trimmedPlainTail: !finalCheck && safeTrimCut > 0
								? seg.slice(safeTrimCut)
								: undefined,
						};
					}
					i++;
					continue;
				}
				if (seg[schemeBody] !== "'") {
					const sq = findSingleQuotedUrlEnd(
						seg,
						schemeBody,
						finalCheck,
					);
					out += seg.slice(lastCut, i) + " ";
					if (
						!sq.closed ||
						(!finalCheck && !sq.permanentClose && sq.end === seg.length)
					) {
						return {
							scrubbed: out,
							unquotedUrlToEnd: false,
							endsInUnquotedUrlHost: "none",
							openSqKeepFrom: sq.firstKeep,
							openSqTentativeKind: sq.tentativeKind,
							openSqCompactKeep: sq.compactKeep,
							pendingNetpath: "none",
							compactPendingSeg: undefined,
							pendingSchemeState: "none",
							trimmedPlainTail: undefined,
						};
					}
					if (sq.permanentClose) safeTrimCut = sq.end;
					lastCut = sq.end;
					i = sq.end;
					continue;
				}
			}
			if (scrubPendingScheme && matchPendingSchemeAtEnd(seg, i + 1)) {
				out += seg.slice(lastCut, i) + " ";
				return {
					scrubbed: out,
					unquotedUrlToEnd: false,
					endsInUnquotedUrlHost: "none",
					openSqKeepFrom: -1,
					openSqTentativeKind: "none",
					openSqCompactKeep: undefined,
					pendingNetpath: "none",
					compactPendingSeg: undefined,
					pendingSchemeState: seg[seg.length - 1] === "/"
						? "colon_slash"
						: "colon",
					trimmedPlainTail: !finalCheck && safeTrimCut > 0
						? seg.slice(safeTrimCut)
						: undefined,
				};
			}
			const np = matchNetpathHost(seg, i + 1, finalCheck);
			if (np.kind === "url_full" || np.kind === "url_host") {
				const searchFrom = np.kind === "url_full" ? np.bodyStart : np.end;
				const sq = findSingleQuotedUrlEnd(
					seg,
					searchFrom,
					finalCheck,
				);
				out += seg.slice(lastCut, i) + " ";
				if (
					!sq.closed ||
					(!finalCheck && !sq.permanentClose && sq.end === seg.length)
				) {
					return {
						scrubbed: out,
						unquotedUrlToEnd: false,
						endsInUnquotedUrlHost: "none",
						openSqKeepFrom: sq.firstKeep,
						openSqTentativeKind: sq.tentativeKind,
						openSqCompactKeep: sq.compactKeep,
						pendingNetpath: "none",
						compactPendingSeg: undefined,
						pendingSchemeState: "none",
						trimmedPlainTail: undefined,
					};
				}
				if (sq.permanentClose) safeTrimCut = sq.end;
				lastCut = sq.end;
				i = sq.end;
				continue;
			}
			if (np.kind === "pending" && !finalCheck) {
				out += seg.slice(lastCut, i) + " ";
				return {
					scrubbed: out,
					unquotedUrlToEnd: false,
					endsInUnquotedUrlHost: "none",
					openSqKeepFrom: -1,
					openSqTentativeKind: "none",
					openSqCompactKeep: undefined,
					pendingNetpath: np.state,
					compactPendingSeg: compactPendingNetpath(
						seg,
						i + 1,
						np,
						"'",
					) ?? (i > 0 ? seg.slice(i) : undefined),
					pendingSchemeState: "none",
					trimmedPlainTail: undefined,
				};
			}
			i++;
			continue;
		}
		if (isAlphaCode(seg.charCodeAt(i))) {
			const schemeBody = matchSchemePrefix(seg, i);
			if (schemeBody !== -1) {
				out += seg.slice(lastCut, i) + " ";
				return {
					scrubbed: out,
					unquotedUrlToEnd: true,
					endsInUnquotedUrlHost: "none",
					openSqKeepFrom: -1,
					openSqTentativeKind: "none",
					openSqCompactKeep: undefined,
					pendingNetpath: "none",
					compactPendingSeg: undefined,
					pendingSchemeState: "none",
					trimmedPlainTail: undefined,
				};
			}
			if (scrubPendingScheme && matchPendingSchemeAtEnd(seg, i)) {
				out += seg.slice(lastCut, i) + " ";
				return {
					scrubbed: out,
					unquotedUrlToEnd: false,
					endsInUnquotedUrlHost: "none",
					openSqKeepFrom: -1,
					openSqTentativeKind: "none",
					openSqCompactKeep: undefined,
					pendingNetpath: "none",
					compactPendingSeg: undefined,
					pendingSchemeState: seg[seg.length - 1] === "/"
						? "colon_slash"
						: "colon",
					trimmedPlainTail: !finalCheck && safeTrimCut > 0
						? seg.slice(safeTrimCut)
						: undefined,
				};
			}
		}
		if (
			ch === "/" &&
			seg[i + 1] === "/" &&
			((i === 0 && !closedSqBeforeSeg) ||
				(i > 0 && isUnquotedNetpathOpener(seg[i - 1])))
		) {
			const np = matchNetpathHost(seg, i, finalCheck);
			if (np.kind === "url_full") {
				out += seg.slice(lastCut, i) + " ";
				return {
					scrubbed: out,
					unquotedUrlToEnd: true,
					endsInUnquotedUrlHost: "none",
					openSqKeepFrom: -1,
					openSqTentativeKind: "none",
					openSqCompactKeep: undefined,
					pendingNetpath: "none",
					compactPendingSeg: undefined,
					pendingSchemeState: "none",
					trimmedPlainTail: undefined,
				};
			}
			if (np.kind === "url_host") {
				out += seg.slice(lastCut, i) + " ";
				if (!finalCheck && np.end === seg.length) {
					return {
						scrubbed: out,
						unquotedUrlToEnd: false,
						endsInUnquotedUrlHost: np.allowAt ? "pre_at" : "post_at",
						openSqKeepFrom: -1,
						openSqTentativeKind: "none",
						openSqCompactKeep: undefined,
						pendingNetpath: "none",
						compactPendingSeg: undefined,
						pendingSchemeState: "none",
						trimmedPlainTail: undefined,
					};
				}
				safeTrimCut = np.end;
				lastCut = np.end;
				i = np.end;
				continue;
			}
			if (np.kind === "pending" && !finalCheck) {
				out += seg.slice(lastCut, i) + " ";
				return {
					scrubbed: out,
					unquotedUrlToEnd: false,
					endsInUnquotedUrlHost: "none",
					openSqKeepFrom: -1,
					openSqTentativeKind: "none",
					openSqCompactKeep: undefined,
					pendingNetpath: np.state,
					compactPendingSeg: compactPendingNetpath(
						seg,
						i,
						np,
						"",
					) ?? (i > 0 ? seg.slice(i) : undefined),
					pendingSchemeState: "none",
					trimmedPlainTail: undefined,
				};
			}
		}
		const cp = seg.codePointAt(i) ?? 0;
		i += cp > 0xffff ? 2 : 1;
	}
	return {
		scrubbed: lastCut === 0 ? seg : out + seg.slice(lastCut),
		unquotedUrlToEnd: false,
		endsInUnquotedUrlHost: "none",
		openSqKeepFrom: -1,
		openSqTentativeKind: "none",
		openSqCompactKeep: undefined,
		pendingNetpath: "none",
		compactPendingSeg: undefined,
		pendingSchemeState: "none",
		trimmedPlainTail: !finalCheck && safeTrimCut > 0
			? seg.slice(safeTrimCut)
			: undefined,
	};
}

function isWordCode(code: number): boolean {
	return (
		(code >= 0x30 && code <= 0x39) ||
		(code >= 0x41 && code <= 0x5a) ||
		code === 0x5f ||
		(code >= 0x61 && code <= 0x7a)
	);
}

function isAsciiDigit(code: number): boolean {
	return code >= 0x30 && code <= 0x39;
}

function isHexDigit(code: number): boolean {
	return (
		(code >= 0x30 && code <= 0x39) ||
		(code >= 0x41 && code <= 0x46) ||
		(code >= 0x61 && code <= 0x66)
	);
}

function isAllowlistedCode(word: string): boolean {
	return (
		word === "ABUSE_BLOCK" ||
		word === "BANNED" ||
		word === "EXCESSIVE_ACCESS"
	);
}

function isValidJsonEscape(ch: string): boolean {
	return (
		ch === '"' ||
		ch === "\\" ||
		ch === "/" ||
		ch === "b" ||
		ch === "f" ||
		ch === "n" ||
		ch === "r" ||
		ch === "t"
	);
}

type JsonFrame =
	| {
		kind: "object";
		state: "key_or_end" | "key" | "colon" | "value" | "comma_or_end";
		key?: string;
	}
	| {
		kind: "array";
		state: "value_or_end" | "value" | "comma_or_end";
	};

type JsonTokenState =
	| {
		kind: "string";
		escaped: boolean;
		unicodeLeft: number;
		forKey: boolean;
		capture: boolean;
		chunks: string[];
	}
	| {
		kind: "number";
		stage:
			| "sign"
			| "zero"
			| "int"
			| "frac_start"
			| "frac"
			| "exp_start"
			| "exp_sign"
			| "exp";
	}
	| {
		kind: "literal";
		literal: "true" | "false" | "null";
		offset: number;
	};

class RestrictionCodeScanner {
	#mode: "start" | "json" | "malformed_json" | "plain" = "start";
	#foundCode: string | undefined;

	// Incremental JSON parser state (O(n) across chunk boundaries)
	#stack: JsonFrame[] = [];
	#expectValue = true;
	#token: JsonTokenState | null = null;
	#committedJson = false;
	#rawRootChunks: string[] = [];

	// Segment-based plain-text scanner state
	#plainParts: string[] = [];
	#plainLen = 0;
	#plainPrevSlash = false;
	#plainWord = "";
	#plainWordTooLong = false;
	#segHasDoubleSlash = false;
	#segDoubleSlashScanWork = 0;
	#plainQuoteCount = 0;
	#suspendedSqQuoteCount = -1;
	#inOpenSq = false;
	#plainClosedSqBeforeBuf = false;
	#segPendingNetpath: PendingNetpathKind = "none";
	#tentativeSqKind: TentativeSqKind = "none";
	#plainInsideUnquotedUrl = false;
	#unquotedUrlHost: UnquotedUrlHostKind = "none";
	#pendingColonState: "none" | "colon" | "colon_slash" = "none";
	#plainPendingBackslash = false;
	#colonWord: string | undefined;
	#colonStage: "colon" | "colon_slash" = "colon";
	#colonPendingNetpath = false;
	#backslashWord: string | undefined;

	get code(): string | undefined {
		return this.#foundCode;
	}

	get done(): boolean {
		return this.#foundCode !== undefined || this.#mode === "malformed_json";
	}

	#getPlainSeg(): string {
		if (this.#plainParts.length === 0) return "";
		if (this.#plainParts.length === 1) return this.#plainParts[0];
		const joined = this.#plainParts.join("");
		this.#plainParts = [joined];
		return joined;
	}

	feed(chunk: string): void {
		let offset = 0;
		while (offset < chunk.length && !this.done) {
			if (this.#mode === "plain") {
				this.#feedPlain(offset === 0 ? chunk : chunk.slice(offset));
				return;
			}
			if (this.#mode === "json") {
				const next = this.#feedJson(chunk, offset);
				if (next === null) return;
				offset = next;
				continue;
			}
			offset = this.#feedStart(chunk, offset);
		}
	}

	#scrubCurrentForColonLookahead(finalPending = false): string {
		if (this.#inOpenSq) {
			const tail = this.#getPlainSeg();
			const sq = findSingleQuotedUrlEnd(tail, 0, finalPending);
			if (
				!sq.closed ||
				(!sq.permanentClose && !finalPending && sq.end === tail.length)
			) {
				return "";
			}
			return scrubPlainUrls(tail.slice(sq.end), finalPending, false, true)
				.scrubbed;
		}
		return scrubPlainUrls(
			this.#getPlainSeg(),
			finalPending,
			false,
			this.#plainClosedSqBeforeBuf,
		).scrubbed;
	}

	prepareColonLookahead(): boolean {
		if (
			this.#mode !== "plain" ||
			this.done ||
			this.#plainInsideUnquotedUrl ||
			this.#unquotedUrlHost !== "none" ||
			(this.#plainLen === 0 && !this.#plainPendingBackslash)
		) {
			return false;
		}
		const already = this.#scanCurrentPlainSegment(false);
		if (already) {
			this.#foundCode = already;
			return false;
		}
		if (this.#plainLen === 0) return false;
		const scrubbed = this.#scrubCurrentForColonLookahead();
		const schemeMatch = /(?:^|[^a-z0-9+.-])([a-z][a-z0-9+.-]*):(\/)?$/i.exec(
			scrubbed,
		);
		if (schemeMatch) {
			const codeMatch = OBS_RESTRICTION_CODE.exec(scrubbed);
			if (!codeMatch) return false;
			this.#colonWord = codeMatch[1];
			this.#colonStage = schemeMatch[2] ? "colon_slash" : "colon";
			this.#colonPendingNetpath = false;
			return true;
		}
		const seg = this.#getPlainSeg();
		const endsWithColon = seg.endsWith(":");
		const endsWithColonSlash = !endsWithColon && seg.endsWith(":/");
		const isPendingColonCarrier =
			(this.#segPendingNetpath === "userinfo" && endsWithColon) ||
			(this.#inOpenSq &&
				(this.#tentativeSqKind === "netpath_userinfo" ||
					this.#tentativeSqKind === "html_val" ||
					this.#tentativeSqKind === "bare_tail") &&
				(endsWithColon || endsWithColonSlash));
		if (!isPendingColonCarrier) {
			return false;
		}
		const pendingCode = OBS_RESTRICTION_CODE.exec(
			this.#scrubCurrentForColonLookahead(true),
		)?.[1];
		if (!pendingCode) return false;
		this.#colonWord = pendingCode;
		this.#colonStage = endsWithColonSlash ? "colon_slash" : "colon";
		this.#colonPendingNetpath = true;
		return true;
	}

	needsColonLookahead(): boolean {
		return (
			this.#mode === "plain" &&
			!this.done &&
			this.#colonWord !== undefined
		);
	}

	disambiguateColonBytes(bytes: Uint8Array, decoder: TextDecoder): number {
		let consumed = 0;
		if (this.#colonPendingNetpath) {
			for (let i = 0; i < bytes.length && this.needsColonLookahead(); i++) {
				consumed = i + 1;
				if (this.#plainPendingBackslash && bytes[i] >= 0x80) {
					this.#plainPendingBackslash = false;
					this.#appendPlainChar("\\");
					if (this.done) {
						this.#colonWord = undefined;
						this.#colonPendingNetpath = false;
						return consumed;
					}
				}
				if (
					this.#colonStage === "colon_slash" &&
					!this.#plainPendingBackslash &&
					!this.#inOpenSq &&
					bytes[i] >= 0x80
				) {
					this.#feedPlain("!");
					this.#colonWord = undefined;
					this.#colonPendingNetpath = false;
					return consumed;
				}
				const decoded = decoder.decode(
					bytes.subarray(i, i + 1),
					{ stream: true },
				);
				if (decoded.length === 0) continue;
				let lastCh = "";
				let lastWasBackslash = false;
				for (const cpCh of decoded) {
					lastWasBackslash = this.#plainPendingBackslash;
					lastCh = cpCh;
					this.#feedPlain(cpCh);
					if (this.done) {
						this.#colonWord = undefined;
						this.#colonPendingNetpath = false;
						return consumed;
					}
				}
				if (lastCh === "\\" && !lastWasBackslash) {
					continue;
				}
				if (lastCh === "/") {
					if (this.#colonStage === "colon") {
						this.#colonStage = "colon_slash";
						continue;
					}
					this.#colonWord = undefined;
					this.#colonPendingNetpath = false;
					return consumed;
				}
				this.#colonWord = undefined;
				this.#colonPendingNetpath = false;
				return consumed;
			}
			return consumed;
		}
		for (let i = 0; i < bytes.length && this.needsColonLookahead(); i++) {
			consumed = i + 1;
			const b = bytes[i];
			if (this.#plainPendingBackslash) {
				this.#plainPendingBackslash = false;
				if (b === 0x2f) {
					if (this.#colonStage === "colon") {
						this.#colonStage = "colon_slash";
						continue;
					}
					this.#resetPlainSegment();
					return consumed;
				}
				this.#foundCode = this.#colonWord;
				this.#colonWord = undefined;
				return consumed;
			}
			if (b === 0x5c) {
				this.#plainPendingBackslash = true;
				continue;
			}
			if (b === 0x2f) {
				if (this.#colonStage === "colon") {
					this.#colonStage = "colon_slash";
					continue;
				}
				this.#resetPlainSegment();
				return consumed;
			}
			this.#foundCode = this.#colonWord;
			this.#colonWord = undefined;
			return consumed;
		}
		return consumed;
	}

	prepareBackslashLookahead(): boolean {
		if (
			this.#mode !== "plain" ||
			this.done ||
			this.#plainInsideUnquotedUrl ||
			this.#unquotedUrlHost !== "none" ||
			!this.#plainPendingBackslash ||
			this.#colonWord !== undefined
		) {
			return false;
		}
		const seg = this.#getPlainSeg();
		const asBackslash = this.#scanPlainTextWithState(
			seg + "\\",
			false,
			false,
		);
		if (!asBackslash) return false;
		const asSlash = this.#scanPlainTextWithState(seg + "/", false, false);
		if (asSlash === asBackslash) {
			this.#foundCode = asBackslash;
			return false;
		}
		this.#backslashWord = asBackslash;
		return true;
	}

	needsBackslashLookahead(): boolean {
		return (
			this.#mode === "plain" &&
			!this.done &&
			this.#backslashWord !== undefined
		);
	}

	disambiguateBackslashByte(b: number): void {
		if (!this.needsBackslashLookahead()) return;
		if (b === 0x2f) {
			this.#resetPlainSegment();
			return;
		}
		this.#foundCode = this.#backslashWord;
		this.#backslashWord = undefined;
	}

	needsEofProbe(): boolean {
		if (
			this.#mode !== "plain" ||
			this.done ||
			this.#plainInsideUnquotedUrl ||
			this.#unquotedUrlHost !== "none" ||
			(this.#plainLen === 0 && !this.#plainPendingBackslash)
		) {
			return false;
		}
		if (this.#scanCurrentPlainSegment(false) !== undefined) {
			return false;
		}
		return this.#scanCurrentPlainSegment(true) !== undefined;
	}

	finish(eof: boolean): string | undefined {
		if (this.#foundCode) return this.#foundCode;
		if (
			this.#mode !== "plain" ||
			this.#plainInsideUnquotedUrl ||
			this.#unquotedUrlHost !== "none"
		) {
			return undefined;
		}
		if (this.#colonWord !== undefined && !this.#colonPendingNetpath) {
			return eof ? this.#colonWord : undefined;
		}
		if (this.#backslashWord !== undefined) {
			return eof ? this.#backslashWord : undefined;
		}
		if (this.#plainLen === 0 && !this.#plainPendingBackslash) {
			return undefined;
		}
		return this.#scanCurrentPlainSegment(eof);
	}

	#feedStart(chunk: string, startIndex: number): number {
		let i = startIndex;
		while (i < chunk.length) {
			const ch = chunk[i];
			if (isJsonWs(ch)) {
				i++;
				continue;
			}
			if (ch === "{" || ch === "[" || ch === '"') {
				this.#mode = "json";
				this.#stack = [];
				this.#expectValue = true;
				this.#token = null;
				this.#committedJson = false;
				this.#rawRootChunks = [];
				return i;
			}
			this.#mode = "plain";
			this.#resetPlainSegment();
			return i;
		}
		return i;
	}

	#resetPlainSegment(): void {
		this.#plainParts = [];
		this.#plainLen = 0;
		this.#plainPrevSlash = false;
		this.#plainWord = "";
		this.#plainWordTooLong = false;
		this.#segHasDoubleSlash = false;
		this.#segDoubleSlashScanWork = 0;
		this.#plainQuoteCount = 0;
		this.#suspendedSqQuoteCount = -1;
		this.#inOpenSq = false;
		this.#plainClosedSqBeforeBuf = false;
		this.#segPendingNetpath = "none";
		this.#tentativeSqKind = "none";
		this.#plainInsideUnquotedUrl = false;
		this.#unquotedUrlHost = "none";
		this.#pendingColonState = "none";
		this.#plainPendingBackslash = false;
		this.#colonWord = undefined;
		this.#colonStage = "colon";
		this.#colonPendingNetpath = false;
		this.#backslashWord = undefined;
	}

	#finishJsonValue(scalarString?: string): void {
		if (this.#stack.length === 0) {
			this.#mode = "start";
			this.#committedJson = false;
			this.#rawRootChunks = [];
			this.#token = null;
			this.#expectValue = true;
			return;
		}
		const parent = this.#stack[this.#stack.length - 1];
		if (parent.kind === "object") {
			if (
				scalarString !== undefined &&
				(parent.key === "code" || parent.key === "errorCode") &&
				!this.#foundCode
			) {
				const match = OBS_EXACT_RESTRICTION_CODE.exec(scalarString.trim());
				if (match) this.#foundCode = match[1];
			}
			parent.key = undefined;
		}
		parent.state = "comma_or_end";
		this.#expectValue = false;
	}

	#abortJsonToMalformedOrPlain(chunk: string, rootChunkStart: number): void {
		this.#token = null;
		this.#stack = [];
		if (this.#committedJson) {
			// Once JSON structure is established (`:` after key or `,` after element),
			// later syntax errors never fall back to plain-text scanning of `message`.
			this.#mode = "malformed_json";
			this.#rawRootChunks = [];
			return;
		}
		const buffered = this.#rawRootChunks.join("") + chunk.slice(rootChunkStart);
		this.#rawRootChunks = [];
		this.#mode = "plain";
		this.#resetPlainSegment();
		this.#feedPlain(buffered);
	}

	#commitJson(): void {
		if (!this.#committedJson) {
			this.#committedJson = true;
			this.#rawRootChunks = [];
		}
	}

	#feedJson(chunk: string, startIndex: number): number | null {
		let i = startIndex;
		const rootChunkStart = startIndex;

		while (i < chunk.length && !this.#foundCode) {
			if (this.#token) {
				if (this.#token.kind === "string") {
					const tok = this.#token;
					const strStart = i;
					let closed = false;
					let invalid = false;
					while (i < chunk.length) {
						const code = chunk.charCodeAt(i);
						if (tok.unicodeLeft > 0) {
							if (!isHexDigit(code)) {
								invalid = true;
								break;
							}
							tok.unicodeLeft--;
							i++;
							continue;
						}
						if (tok.escaped) {
							tok.escaped = false;
							const esc = chunk[i];
							if (esc === "u") {
								tok.unicodeLeft = 4;
								i++;
								continue;
							}
							if (!isValidJsonEscape(esc)) {
								invalid = true;
								break;
							}
							i++;
							continue;
						}
						if (code < 0x20) {
							invalid = true;
							break;
						}
						if (code === 0x5c) {
							tok.escaped = true;
							i++;
							continue;
						}
						if (code === 0x22) {
							closed = true;
							break;
						}
						i++;
					}
					if (invalid) {
						this.#abortJsonToMalformedOrPlain(chunk, rootChunkStart);
						return null;
					}
					if (!closed) {
						if ((tok.forKey || tok.capture) && strStart < chunk.length) {
							tok.chunks.push(chunk.slice(strStart));
						}
						break;
					}
					let decoded: string | undefined;
					if (tok.forKey || tok.capture) {
						tok.chunks.push(chunk.slice(strStart, i + 1));
						try {
							decoded = JSON.parse(tok.chunks.join("")) as string;
						} catch {
							this.#abortJsonToMalformedOrPlain(chunk, rootChunkStart);
							return null;
						}
					}
					i++;
					this.#token = null;
					if (tok.forKey) {
						const top = this.#stack[this.#stack.length - 1];
						if (top && top.kind === "object") {
							top.key = decoded;
							top.state = "colon";
						}
					} else {
						this.#finishJsonValue(decoded);
						if (this.#mode === "start" && !this.#foundCode) {
							return i;
						}
					}
					continue;
				}

				if (this.#token.kind === "literal") {
					const tok = this.#token;
					let invalid = false;
					while (i < chunk.length && tok.offset < tok.literal.length) {
						if (chunk[i] !== tok.literal[tok.offset]) {
							invalid = true;
							break;
						}
						tok.offset++;
						i++;
					}
					if (invalid) {
						this.#abortJsonToMalformedOrPlain(chunk, rootChunkStart);
						return null;
					}
					if (tok.offset < tok.literal.length) break;
					this.#token = null;
					this.#finishJsonValue(undefined);
					if (this.#mode === "start" && !this.#foundCode) {
						return i;
					}
					continue;
				}

				// #token.kind === "number"
				const tok = this.#token;
				let invalid = false;
				let completed = false;
				while (i < chunk.length) {
					const ch = chunk[i];
					const code = chunk.charCodeAt(i);
					switch (tok.stage) {
						case "sign":
							if (ch === "0") {
								tok.stage = "zero";
								i++;
							} else if (isAsciiDigit(code)) {
								tok.stage = "int";
								i++;
							} else {
								invalid = true;
							}
							break;
						case "zero":
							if (isAsciiDigit(code)) invalid = true;
							else if (ch === ".") {
								tok.stage = "frac_start";
								i++;
							} else if (ch === "e" || ch === "E") {
								tok.stage = "exp_start";
								i++;
							} else completed = true;
							break;
						case "int":
							if (isAsciiDigit(code)) i++;
							else if (ch === ".") {
								tok.stage = "frac_start";
								i++;
							} else if (ch === "e" || ch === "E") {
								tok.stage = "exp_start";
								i++;
							} else completed = true;
							break;
						case "frac_start":
							if (isAsciiDigit(code)) {
								tok.stage = "frac";
								i++;
							} else invalid = true;
							break;
						case "frac":
							if (isAsciiDigit(code)) i++;
							else if (ch === "e" || ch === "E") {
								tok.stage = "exp_start";
								i++;
							} else completed = true;
							break;
						case "exp_start":
							if (ch === "+" || ch === "-") {
								tok.stage = "exp_sign";
								i++;
							} else if (isAsciiDigit(code)) {
								tok.stage = "exp";
								i++;
							} else invalid = true;
							break;
						case "exp_sign":
							if (isAsciiDigit(code)) {
								tok.stage = "exp";
								i++;
							} else invalid = true;
							break;
						case "exp":
							if (isAsciiDigit(code)) i++;
							else completed = true;
							break;
					}
					if (invalid || completed) break;
				}
				if (invalid) {
					this.#abortJsonToMalformedOrPlain(chunk, rootChunkStart);
					return null;
				}
				if (!completed) break;
				this.#token = null;
				this.#finishJsonValue(undefined);
				if (this.#mode === "start" && !this.#foundCode) {
					return i;
				}
				continue;
			}

			while (i < chunk.length && isJsonWs(chunk[i])) i++;
			if (i >= chunk.length) break;
			const ch = chunk[i];

			if (this.#expectValue) {
				if (ch === "{") {
					this.#stack.push({ kind: "object", state: "key_or_end" });
					this.#expectValue = false;
					i++;
					continue;
				}
				if (ch === "[") {
					this.#stack.push({ kind: "array", state: "value_or_end" });
					this.#expectValue = false;
					i++;
					continue;
				}
				if (ch === '"') {
					const parent = this.#stack.length > 0
						? this.#stack[this.#stack.length - 1]
						: null;
					const capture = Boolean(
						parent &&
							parent.kind === "object" &&
							(parent.key === "code" || parent.key === "errorCode") &&
							!this.#foundCode,
					);
					this.#token = {
						kind: "string",
						escaped: false,
						unicodeLeft: 0,
						forKey: false,
						capture,
						chunks: capture ? ['"'] : [],
					};
					i++;
					continue;
				}
				const code = chunk.charCodeAt(i);
				if (ch === "-") {
					this.#token = { kind: "number", stage: "sign" };
					i++;
					continue;
				}
				if (ch === "0") {
					this.#token = { kind: "number", stage: "zero" };
					i++;
					continue;
				}
				if (isAsciiDigit(code)) {
					this.#token = { kind: "number", stage: "int" };
					i++;
					continue;
				}
				if (ch === "t") {
					this.#token = { kind: "literal", literal: "true", offset: 1 };
					i++;
					continue;
				}
				if (ch === "f") {
					this.#token = { kind: "literal", literal: "false", offset: 1 };
					i++;
					continue;
				}
				if (ch === "n") {
					this.#token = { kind: "literal", literal: "null", offset: 1 };
					i++;
					continue;
				}
				this.#abortJsonToMalformedOrPlain(chunk, rootChunkStart);
				return null;
			}

			const top = this.#stack[this.#stack.length - 1];
			if (top.kind === "object") {
				if (top.state === "key_or_end") {
					if (ch === "}") {
						this.#stack.pop();
						i++;
						this.#finishJsonValue(undefined);
						if (this.#mode === "start" && !this.#foundCode) {
							return i;
						}
						continue;
					}
					top.state = "key";
				}
				if (top.state === "key") {
					if (ch !== '"') {
						this.#abortJsonToMalformedOrPlain(chunk, rootChunkStart);
						return null;
					}
					this.#token = {
						kind: "string",
						escaped: false,
						unicodeLeft: 0,
						forKey: true,
						capture: false,
						chunks: ['"'],
					};
					i++;
					continue;
				}
				if (top.state === "colon") {
					if (ch !== ":") {
						this.#abortJsonToMalformedOrPlain(chunk, rootChunkStart);
						return null;
					}
					this.#commitJson();
					i++;
					top.state = "value";
					this.#expectValue = true;
					continue;
				}
				if (ch === ",") {
					i++;
					top.state = "key";
					top.key = undefined;
					continue;
				}
				if (ch === "}") {
					this.#stack.pop();
					i++;
					this.#finishJsonValue(undefined);
					if (this.#mode === "start" && !this.#foundCode) {
						return i;
					}
					continue;
				}
				this.#abortJsonToMalformedOrPlain(chunk, rootChunkStart);
				return null;
			}

			if (top.state === "value_or_end") {
				if (ch === "]") {
					this.#stack.pop();
					i++;
					this.#finishJsonValue(undefined);
					if (this.#mode === "start" && !this.#foundCode) {
						return i;
					}
					continue;
				}
				top.state = "value";
				this.#expectValue = true;
				continue;
			}
			if (ch === ",") {
				this.#commitJson();
				i++;
				top.state = "value";
				this.#expectValue = true;
				continue;
			}
			if (ch === "]") {
				this.#stack.pop();
				i++;
				this.#finishJsonValue(undefined);
				if (this.#mode === "start" && !this.#foundCode) {
					return i;
				}
				continue;
			}
			this.#abortJsonToMalformedOrPlain(chunk, rootChunkStart);
			return null;
		}

		if (
			this.#mode === "json" &&
			!this.#committedJson &&
			!this.#foundCode &&
			rootChunkStart < chunk.length
		) {
			this.#rawRootChunks.push(chunk.slice(rootChunkStart));
		}
		return null;
	}

	#scanPlainTextWithState(
		text: string,
		finalCheck: boolean,
		recordState: boolean,
	): string | undefined {
		if (this.#inOpenSq) {
			const sq = findSingleQuotedUrlEnd(text, 0, finalCheck);
			if (
				!sq.closed ||
				(!finalCheck && !sq.permanentClose && sq.end === text.length)
			) {
				if (
					recordState &&
					!finalCheck &&
					!this.#plainPendingBackslash
				) {
					if (sq.compactKeep !== undefined) {
						this.#plainParts = [sq.compactKeep];
						this.#plainLen = sq.compactKeep.length;
						this.#segHasDoubleSlash = sq.compactKeep.includes("//");
					} else if (sq.firstKeep > 0) {
						const kept = sq.firstKeep < text.length
							? text.slice(sq.firstKeep)
							: "";
						this.#plainParts = kept.length > 0 ? [kept] : [];
						this.#plainLen = kept.length;
						this.#segHasDoubleSlash = kept.includes("//");
					}
					this.#tentativeSqKind = sq.tentativeKind;
					this.#suspendedSqQuoteCount = this.#tentativeSqKind === "none"
						? this.#plainQuoteCount
						: -1;
				}
				return undefined;
			}
			const rest = text.slice(sq.end);
			if (
				recordState &&
				sq.permanentClose &&
				!this.#plainPendingBackslash
			) {
				this.#inOpenSq = false;
				this.#plainClosedSqBeforeBuf = true;
				this.#plainParts = rest.length > 0 ? [rest] : [];
				this.#plainLen = rest.length;
				this.#segHasDoubleSlash = rest.includes("//");
				this.#tentativeSqKind = "none";
				this.#suspendedSqQuoteCount = -1;
			}
			if (rest.length === 0) return undefined;
			return this.#scanPlainSegment(rest, finalCheck, recordState, true);
		}
		if (text.length === 0) return undefined;
		return this.#scanPlainSegment(
			text,
			finalCheck,
			recordState,
			this.#plainClosedSqBeforeBuf,
		);
	}

	#scanCurrentPlainSegment(
		finalCheck: boolean,
		recordState = false,
	): string | undefined {
		if (
			this.#plainInsideUnquotedUrl ||
			this.#unquotedUrlHost !== "none"
		) {
			return undefined;
		}
		const seg = this.#getPlainSeg();
		if (this.#plainPendingBackslash) {
			if (finalCheck) {
				return this.#scanPlainTextWithState(seg + "\\", true, false);
			}
			const asBackslash = this.#scanPlainTextWithState(
				seg + "\\",
				false,
				false,
			);
			if (!asBackslash) return undefined;
			const asSlash = this.#scanPlainTextWithState(
				seg + "/",
				false,
				false,
			);
			return asSlash === asBackslash ? asBackslash : undefined;
		}
		return this.#scanPlainTextWithState(seg, finalCheck, recordState);
	}

	#tryEarlyPlainScan(): void {
		if (
			this.#plainInsideUnquotedUrl ||
			this.#unquotedUrlHost !== "none"
		) return;
		if (
			this.#suspendedSqQuoteCount !== -1 &&
			this.#plainQuoteCount === this.#suspendedSqQuoteCount
		) {
			return;
		}
		this.#suspendedSqQuoteCount = -1;
		if (this.#segHasDoubleSlash) {
			if (this.#segDoubleSlashScanWork >= OBS_ERROR_BODY_LIMIT * 8) {
				return;
			}
			this.#segDoubleSlashScanWork += this.#plainPendingBackslash
				? this.#plainLen * 2
				: this.#plainLen;
		}
		const hit = this.#scanCurrentPlainSegment(false, true);
		if (hit) this.#foundCode = hit;
	}

	#appendPlainChar(ch: string): void {
		if (ch === "/" && this.#plainPrevSlash) {
			this.#segHasDoubleSlash = true;
		}
		if (ch === "'") {
			this.#plainQuoteCount++;
		}
		this.#plainPrevSlash = ch === "/";
		this.#plainParts.push(ch);
		this.#plainLen += ch.length;
		if (this.#pendingColonState === "colon") {
			if (ch === "/") {
				this.#pendingColonState = "colon_slash";
			} else {
				this.#pendingColonState = "none";
				this.#tryEarlyPlainScan();
				if (
					this.#foundCode ||
					this.#unquotedUrlHost !== "none" ||
					this.#plainInsideUnquotedUrl
				) {
					return;
				}
			}
		} else if (this.#pendingColonState === "colon_slash") {
			this.#pendingColonState = "none";
			this.#tryEarlyPlainScan();
			if (
				this.#foundCode ||
				this.#unquotedUrlHost !== "none" ||
				this.#plainInsideUnquotedUrl
			) {
				return;
			}
		}
		const code = ch.charCodeAt(0);
		if (ch.length === 1 && isWordCode(code)) {
			if (!this.#plainWordTooLong) {
				if (this.#plainWord.length < OBS_MAX_CODE_LEN) {
					this.#plainWord += ch;
				} else {
					this.#plainWordTooLong = true;
				}
			}
			if (this.#segPendingNetpath === "ipv6_addr" && !isHexDigit(code)) {
				this.#segPendingNetpath = "none";
				this.#tryEarlyPlainScan();
			} else if (
				this.#inOpenSq &&
				this.#tentativeSqKind === "netpath_ipv6_addr" &&
				!isHexDigit(code)
			) {
				this.#tryEarlyPlainScan();
			} else if (
				this.#plainWordTooLong &&
				this.#plainLen >= 1024 &&
				((this.#segPendingNetpath === "host" ||
					this.#segPendingNetpath === "userinfo" ||
					this.#segPendingNetpath === "post_at_host" ||
					this.#segPendingNetpath === "ipv6_zone") ||
					(this.#inOpenSq &&
						(this.#tentativeSqKind === "netpath" ||
							this.#tentativeSqKind === "netpath_userinfo" ||
							this.#tentativeSqKind === "netpath_post_at_host" ||
							this.#tentativeSqKind === "netpath_ipv6_zone")))
			) {
				this.#tryEarlyPlainScan();
			}
			return;
		}
		const prevWord = !this.#plainWordTooLong ? this.#plainWord : "";
		this.#plainWord = "";
		this.#plainWordTooLong = false;
		const isHighSurrogate = ch.length === 1 && code >= 0xd800 && code <= 0xdbff;
		if (isHighSurrogate) return;
		const cp = ch.codePointAt(0) ?? code;
		if (prevWord && isAllowlistedCode(prevWord)) {
			if (
				((this.#segPendingNetpath === "host" ||
					this.#segPendingNetpath === "post_at_host") &&
					isNetpathHostLabelCp(cp)) ||
				(this.#segPendingNetpath === "userinfo" &&
					isNetpathUserinfoCp(cp)) ||
				(this.#segPendingNetpath === "ipv6_zone" &&
					isPendingNetpathStayCp("ipv6_zone", ch, cp))
			) {
				return;
			}
			if (
				this.#inOpenSq &&
				this.#tentativeSqKind !== "none" &&
				this.#tentativeSqKind !== "netpath_ipv6_addr" &&
				!isTentativeSqWake(this.#tentativeSqKind, ch, cp)
			) {
				return;
			}
			if (
				this.#suspendedSqQuoteCount !== -1 &&
				this.#plainQuoteCount === this.#suspendedSqQuoteCount
			) {
				return;
			}
			// Do not defer `-`/`+`/`.` for compound schemes (matching HEAD): `BANNED-detail` must halt in 1 pull.
			this.#tryEarlyPlainScan();
			return;
		}
		if (this.#segPendingNetpath !== "none") {
			if (!isPendingNetpathStayCp(this.#segPendingNetpath, ch, cp)) {
				this.#segPendingNetpath = "none";
				this.#tryEarlyPlainScan();
				return;
			}
		}
		if (
			this.#tentativeSqKind !== "none" &&
			isTentativeSqWake(this.#tentativeSqKind, ch, cp)
		) {
			this.#tryEarlyPlainScan();
		}
	}

	#feedPlain(chunk: string): void {
		for (let i = 0; i < chunk.length && !this.#foundCode; i++) {
			const code = chunk.charCodeAt(i);
			let ch = chunk[i];
			if (
				code >= 0xd800 &&
				code <= 0xdbff &&
				i + 1 < chunk.length
			) {
				const nextCode = chunk.charCodeAt(i + 1);
				if (nextCode >= 0xdc00 && nextCode <= 0xdfff) {
					ch = chunk.slice(i, i + 2);
					i++;
				}
			}
			if (isPlainBoundary(ch, code)) {
				if (
					!this.#plainInsideUnquotedUrl &&
					this.#unquotedUrlHost === "none"
				) {
					if (this.#plainPendingBackslash) {
						this.#plainPendingBackslash = false;
						this.#appendPlainChar("\\");
						if (this.#foundCode) return;
					}
					if (this.#plainLen > 0) {
						const hit = this.#scanCurrentPlainSegment(true);
						if (hit) {
							this.#foundCode = hit;
							return;
						}
					}
				}
				this.#resetPlainSegment();
				continue;
			}
			if (this.#plainInsideUnquotedUrl) {
				continue;
			}
			if (this.#unquotedUrlHost !== "none") {
				if (this.#plainPendingBackslash) {
					this.#plainPendingBackslash = false;
					if (ch === "/") {
						this.#unquotedUrlHost = "none";
						this.#plainInsideUnquotedUrl = true;
						this.#plainPrevSlash = false;
						continue;
					}
					this.#unquotedUrlHost = "none";
					this.#appendPlainChar("\\");
					if (this.#foundCode) return;
					this.#appendPlainChar(ch);
					continue;
				}
				if (ch === "/" || ch === "?" || ch === "#") {
					this.#unquotedUrlHost = "none";
					this.#plainInsideUnquotedUrl = true;
					this.#plainPrevSlash = false;
					continue;
				}
				if (this.#unquotedUrlHost === "pre_at" && ch === "@") {
					this.#unquotedUrlHost = "none";
					this.#plainParts = ["//@"];
					this.#plainLen = 3;
					this.#plainPrevSlash = false;
					this.#plainClosedSqBeforeBuf = false;
					this.#segHasDoubleSlash = true;
					this.#segPendingNetpath = "after_at";
					continue;
				}
				if (
					this.#unquotedUrlHost === "pre_at" &&
					(ch === "+" || ch === "$")
				) {
					this.#unquotedUrlHost = "none";
					this.#plainParts = ["//", ch];
					this.#plainLen = 3;
					this.#plainPrevSlash = false;
					this.#plainClosedSqBeforeBuf = false;
					this.#segHasDoubleSlash = true;
					this.#segPendingNetpath = "userinfo";
					continue;
				}
				const cp = ch.codePointAt(0) ?? code;
				if (isUnquotedHostCp(cp)) {
					this.#plainPrevSlash = false;
					continue;
				}
				if (ch === "\\") {
					this.#plainPendingBackslash = true;
					this.#plainPrevSlash = false;
					continue;
				}
				this.#unquotedUrlHost = "none";
			}
			if (this.#plainPendingBackslash) {
				this.#plainPendingBackslash = false;
				if (ch === "/") {
					this.#appendPlainChar("/");
					continue;
				}
				this.#appendPlainChar("\\");
				if (this.#foundCode) return;
			} else if (ch === "\\") {
				this.#plainPendingBackslash = true;
				const hasPendingWord = !this.#plainWordTooLong &&
					isAllowlistedCode(this.#plainWord) &&
					!(this.#inOpenSq &&
						this.#tentativeSqKind !== "none" &&
						!isTentativeSqWake(this.#tentativeSqKind, "\\", 0x5c));
				const wakesPendingNetpath = this.#segPendingNetpath !== "none" &&
					!isPendingNetpathStayCp(this.#segPendingNetpath, "\\", 0x5c);
				const wakesTentativeSq = this.#inOpenSq &&
					this.#tentativeSqKind !== "none" &&
					isTentativeSqWake(this.#tentativeSqKind, "\\", 0x5c);
				if (hasPendingWord || wakesPendingNetpath || wakesTentativeSq) {
					this.#tryEarlyPlainScan();
					if (this.#foundCode) return;
				}
				continue;
			}
			this.#appendPlainChar(ch);
		}
	}

	#scanPlainSegment(
		seg: string,
		finalCheck: boolean,
		recordState = false,
		closedSqBeforeSeg = false,
	): string | undefined {
		const {
			scrubbed,
			unquotedUrlToEnd,
			endsInUnquotedUrlHost,
			openSqKeepFrom,
			openSqTentativeKind,
			openSqCompactKeep,
			pendingNetpath,
			compactPendingSeg,
			pendingSchemeState,
			trimmedPlainTail,
		} = scrubPlainUrls(seg, finalCheck, !finalCheck, closedSqBeforeSeg);
		const found = OBS_RESTRICTION_CODE.exec(scrubbed);
		if (!found) {
			if (
				recordState &&
				!finalCheck &&
				!this.#plainPendingBackslash
			) {
				if (unquotedUrlToEnd) {
					this.#plainInsideUnquotedUrl = true;
					this.#unquotedUrlHost = "none";
					this.#plainWord = "";
					this.#plainWordTooLong = false;
					this.#segPendingNetpath = "none";
					this.#tentativeSqKind = "none";
				} else if (endsInUnquotedUrlHost !== "none") {
					this.#unquotedUrlHost = endsInUnquotedUrlHost;
					this.#plainParts = [];
					this.#plainLen = 0;
					this.#plainWord = "";
					this.#plainWordTooLong = false;
					this.#plainClosedSqBeforeBuf = true;
					this.#segHasDoubleSlash = false;
					this.#segPendingNetpath = "none";
					this.#tentativeSqKind = "none";
					this.#suspendedSqQuoteCount = -1;
					this.#pendingColonState = "none";
				} else if (openSqKeepFrom >= 0) {
					this.#inOpenSq = true;
					this.#segPendingNetpath = "none";
					if (openSqCompactKeep !== undefined) {
						this.#plainParts = [openSqCompactKeep];
						this.#plainLen = openSqCompactKeep.length;
						this.#segHasDoubleSlash = openSqCompactKeep.includes("//");
					} else {
						const kept = openSqKeepFrom < seg.length
							? seg.slice(openSqKeepFrom)
							: "";
						this.#plainParts = kept.length > 0 ? [kept] : [];
						this.#plainLen = kept.length;
						this.#segHasDoubleSlash = kept.includes("//");
					}
					this.#tentativeSqKind = openSqTentativeKind;
					this.#suspendedSqQuoteCount = this.#tentativeSqKind === "none"
						? this.#plainQuoteCount
						: -1;
				} else {
					this.#segPendingNetpath = pendingNetpath;
					if (compactPendingSeg !== undefined) {
						this.#plainParts = [compactPendingSeg];
						this.#plainLen = compactPendingSeg.length;
						this.#plainClosedSqBeforeBuf = false;
					} else if (!this.#inOpenSq && trimmedPlainTail !== undefined) {
						this.#plainParts = trimmedPlainTail.length > 0
							? [trimmedPlainTail]
							: [];
						this.#plainLen = trimmedPlainTail.length;
						this.#plainClosedSqBeforeBuf = true;
						this.#segHasDoubleSlash = trimmedPlainTail.includes("//");
					}
					this.#tentativeSqKind = "none";
					if (pendingSchemeState !== "none") {
						this.#pendingColonState = pendingSchemeState;
					}
				}
			}
			return undefined;
		}
		if (!finalCheck && found.index + found[0].length === scrubbed.length) {
			return undefined;
		}
		return found[1];
	}
}

export async function readRestrictionCode(
	response: Response,
	signal?: AbortSignal,
	bodyTimeoutMs = OBS_ERROR_BODY_TIMEOUT_MS,
): Promise<string | undefined> {
	if (!response.body || signal?.aborted) {
		void response.body?.cancel().catch(() => {});
		return undefined;
	}
	const reader = typeof response.body.getReader === "function"
		? response.body.getReader()
		: null;
	if (!reader) {
		void response.body.cancel?.().catch(() => {});
		return undefined;
	}
	const controller = new AbortController();
	const onCallerAbort = () => controller.abort(signal?.reason);
	signal?.addEventListener("abort", onCallerAbort, { once: true });
	const deadline = performance.now() + bodyTimeoutMs;
	const timeoutError = new Error("OBS error body timeout");
	const timer = setTimeout(
		() => controller.abort(timeoutError),
		bodyTimeoutMs,
	);
	const decoder = new TextDecoder();
	const scanner = new RestrictionCodeScanner();
	let total = 0;
	let eof = false;
	let truncatedBySlice = false;
	let leftoverBytes: Uint8Array | null = null;
	try {
		while (total < OBS_ERROR_BODY_LIMIT) {
			if (performance.now() >= deadline || controller.signal.aborted) {
				controller.abort(timeoutError);
				break;
			}
			const { done, value } = await abortable(
				() => reader.read(),
				controller.signal,
			);
			if (performance.now() >= deadline || controller.signal.aborted) {
				controller.abort(timeoutError);
				break;
			}
			if (done) {
				eof = true;
				break;
			}
			if (!value || value.byteLength === 0) continue;
			const remaining = OBS_ERROR_BODY_LIMIT - total;
			let slice = value;
			if (value.byteLength > remaining) {
				slice = value.subarray(0, remaining);
				truncatedBySlice = true;
				leftoverBytes = value.subarray(remaining);
			}
			total += slice.byteLength;
			scanner.feed(decoder.decode(slice, { stream: true }));
			if (scanner.done) break;
		}
		// Flush incomplete UTF-8 only on confirmed EOF so byte-limit cuts mid-codepoint
		// never emit U+FFFD and falsely terminate a trailing hostname.
		if (eof && !scanner.done && total > 0 && !controller.signal.aborted) {
			scanner.feed(decoder.decode());
		}
		if (!scanner.done && !eof && !controller.signal.aborted) {
			let colonBudget = 7;
			let hasUnconsumedLeftover = truncatedBySlice;
			const needColon = scanner.prepareColonLookahead();
			if (needColon && leftoverBytes && leftoverBytes.byteLength > 0) {
				const lookSlice = leftoverBytes.subarray(0, colonBudget);
				const consumed = scanner.disambiguateColonBytes(lookSlice, decoder);
				colonBudget -= consumed;
				hasUnconsumedLeftover = leftoverBytes.byteLength > consumed;
			}
			const needBackslash = !scanner.done &&
				!scanner.needsColonLookahead() &&
				scanner.prepareBackslashLookahead();
			if (
				needBackslash &&
				leftoverBytes &&
				leftoverBytes.byteLength > 0
			) {
				scanner.disambiguateBackslashByte(leftoverBytes[0]);
			}
			const needProbe = !scanner.done && (
				(scanner.needsColonLookahead() && colonBudget > 0) ||
				scanner.needsBackslashLookahead() ||
				(!hasUnconsumedLeftover &&
					total >= OBS_ERROR_BODY_LIMIT &&
					scanner.needsEofProbe())
			);
			if (needProbe) {
				while (performance.now() < deadline && !controller.signal.aborted) {
					const { done, value } = await abortable(
						() => reader.read(),
						controller.signal,
					);
					if (performance.now() >= deadline || controller.signal.aborted) {
						controller.abort(timeoutError);
						break;
					}
					if (done) {
						eof = true;
						if (!scanner.done && total > 0) {
							scanner.feed(decoder.decode());
						}
						break;
					}
					if (!value || value.byteLength === 0) continue;
					if (scanner.needsColonLookahead() && colonBudget > 0) {
						const lookSlice = value.subarray(0, colonBudget);
						const consumed = scanner.disambiguateColonBytes(
							lookSlice,
							decoder,
						);
						colonBudget -= consumed;
						if (
							!scanner.done &&
							((scanner.needsColonLookahead() && colonBudget > 0) ||
								(consumed === value.byteLength &&
									scanner.needsEofProbe()))
						) {
							continue;
						}
					} else if (scanner.needsBackslashLookahead()) {
						scanner.disambiguateBackslashByte(value[0]);
					}
					break;
				}
			}
		}
	} catch {
		// Timed-out/aborted reads never synthesize EOF; ignore partial UTF-8 tails.
	} finally {
		clearTimeout(timer);
		signal?.removeEventListener("abort", onCallerAbort);
		// Do not await cancel(): a stalled response stream's cancel() may hang.
		void reader.cancel().catch(() => {});
	}
	return scanner.finish(eof);
}

function toBodyBytes(buf: Buffer): Uint8Array<ArrayBuffer> {
	return buf.buffer instanceof ArrayBuffer
		? new Uint8Array(buf.buffer, buf.byteOffset, buf.byteLength)
		: new Uint8Array(buf);
}
export interface ObsMetadata {
	status: string;
	name: string;
	mime: string;
	type: string;
	hash: string;
	cksum: string;
	size: number | string;
	ctimeMillis: number;
	imageDetails?: {
		format: string;
		height: number;
		width: number;
		signature: string;
	};
	videoMp4Details?: {
		size: number;
		durationMillis: number;
		height: number;
		width: number;
		format: string;
		status: string;
	};
	audioM4aDetails?: {
		size: number;
		durationMillis: number;
		format: string;
		status: string;
	};
	svc: string;
	offset: number;
	ctime: string;
	oid: string;
	userid: string;
	sid: string;
}

export class LineObs {
	client: BaseClient;
	prefix = "https://obs.line-apps.com/";
	constructor(client: BaseClient) {
		this.client = client;
	}

	/**
	 * Obs answers a failed download with a plain HTTP error status and an empty,
	 * HTML or JSON error body. Passing that body on as if it were the object
	 * turns an expired (FILE_EXPIRE_TIMESTAMP) or unsent object into an
	 * unrelated "encrypted data too short" / "Unexpected end of JSON input", so
	 * every download stops at the status instead. Only the allowlisted account
	 * restriction codes are extracted; raw body bytes stay out of the message
	 * on purpose because obs error pages embed signed urls.
	 */
	async #ensureOk(
		response: Response,
		what: string,
		signal?: AbortSignal,
	): Promise<Response> {
		if (!response.ok) {
			const code = await readRestrictionCode(response, signal);
			throw new InternalError(
				"ObsError",
				`${what}: HTTP ${response.status}${code ? ` / ${code}` : ""}`,
				code ? { status: response.status, code } : { status: response.status },
			);
		}
		return response;
	}

	/**
	 * @description Downloads media from a URL that a message carries. An error
	 * page is refused, not returned as the media.
	 */
	public async downloadMediaUrl(
		url: string,
		signal?: AbortSignal,
	): Promise<Blob> {
		const response = await this.client.fetch(url, { signal });
		return await (await this.#ensureOk(
			response,
			"Media URL download failed",
			signal,
		)).blob();
	}

	/**
	 * Gets a message image URI by appending the given message ID to the prefixSticker
	 * @param {string} [messageId] - The message ID to use in the URLSticker
	 * @param {boolean} [isPreview=false] - Whether to append '/preview' to the URL.
	 * @return {string} The getted message image
	 */
	public getMessageDataUrl(
		messageId: string,
		isPreview: boolean = false,
		square: boolean = false,
	): string {
		return `${this.prefix}r/${square ? "g2" : "talk"}/m/${messageId}${
			isPreview ? "/preview" : ""
		}`;
	}

	/**
	 * Gets a message image URI by appending the given message ID to the prefixSticker
	 * @param {string} [messageId] - The message ID to use in the URLSticker
	 * @return {string} The getted message image
	 */
	public getMessageMetadataUrl(
		messageId: string,
		square: boolean = false,
	): string {
		return `${this.prefix}r/${
			square ? "g2" : "talk"
		}/m/${messageId}/object_info.obs`;
	}

	/**
	 * @description Gets the message's data from LINE Obs.
	 */
	public async downloadMessageData(options: {
		messageId: string;
		isPreview?: boolean;
		isSquare?: boolean;
		signal?: AbortSignal;
	}): Promise<File> {
		if (!this.client.authToken) {
			throw new InternalError(
				"Not setup yet",
				"Please call 'login()' first",
			);
		}
		const { messageId, isPreview, isSquare, signal } = {
			isPreview: false,
			isSquare: false,
			...options,
		};
		const response = await this.client.fetch(
			this.getMessageDataUrl(messageId, isPreview, isSquare),
			{
				signal,
				headers: {
					accept: "application/json, text/plain, */*",
					"x-line-application": this.client.request.systemType,
					"x-Line-access": this.client.authToken,
				},
			},
		);
		const blob = await (await this.#ensureOk(
			response,
			"Message data download failed",
			signal,
		)).blob();
		const fileInfo = await this.getMessageObsMetadata({
			messageId,
			isSquare,
			signal,
		});
		return new File([blob], fileInfo.name, { type: blob.type });
	}

	/**
	 * @description Gets the message's data from LINE Obs.
	 */
	public async getMessageObsMetadata(options: {
		messageId: string;
		isSquare?: boolean;
		signal?: AbortSignal;
	}): Promise<ObsMetadata> {
		if (!this.client.authToken) {
			throw new InternalError(
				"Not setup yet",
				"Please call 'login()' first",
			);
		}
		const { messageId, isSquare, signal } = {
			isSquare: false,
			...options,
		};
		const r = await this.client.fetch(
			this.getMessageMetadataUrl(messageId, isSquare),
			{
				signal,
				headers: {
					accept: "application/json, text/plain, */*",
					"x-line-application": this.client.request.systemType,
					"x-Line-access": this.client.authToken,
				},
			},
		);
		return (await this.#ensureOk(
			r,
			"Message metadata request failed",
			signal,
		)).json();
	}

	/**
	 * @description Upload obs message to talk.
	 */
	public async uploadObjTalk(
		to: string,
		type: ObjType,
		data: Blob,
		oid?: string,
		filename?: string,
		durationMs?: number,
	): Promise<{
		objId: string;
		objHash: string;
		headers: Headers;
	}> {
		if (!this.client.authToken) {
			throw new InternalError(
				"Not setup yet",
				"Please call 'login()' first",
			);
		}
		const ext = MimeType[data.type as keyof typeof MimeType];
		const reqseqValue = await this.client.getReqseq("talk");
		const param: {
			oid: string;
			reqseq?: string;
			tomid?: string;
			ver: string;
			name: string;
			type: string;
			cat?: string;
			duration?: string;
		} = {
			ver: "2.0",
			name: filename || "linejs." + ext,
			type,
			...oid ? { oid: oid } : {
				oid: "reqseq",
				tomid: to,
				reqseq: reqseqValue.toString(),
			},
		};
		if (type === "image") {
			param.cat = "original";
		} else if (type === "gif") {
			param.cat = "original";
			param.type = "image";
		} else if (type === "audio" || type === "video") {
			// LINE uses this obs param verbatim as the displayed length (it does not
			// recompute it from the uploaded file), so a caller-supplied real duration
			// must be honoured; keep the historical value as the fallback.
			param.duration = (durationMs ?? 1919).toString();
		}
		const toType: "talk" | "g2" = to[0] === "m" || to[0] === "t"
			? "g2"
			: "talk";
		return await this.uploadObjectForService({
			data,
			oType: type,
			obsPath: `${toType}/m/${oid ?? "reqseq"}`,
			filename: param.name,
			params: param,
		});
	}

	async uploadObjectForService(options: {
		data: Blob;
		oType?: ObjType;
		obsPath?: string;
		params?: Record<string, string | undefined>;
		filename?: string;
		addHeaders?: Record<string, string>;
	}): Promise<
		{ objId: string; objHash: string; headers: Headers }
	> {
		this.client.log("Obs.uploadObjectForService", options);
		let {
			data,
			oType,
			obsPath,
			params,
			filename,
			addHeaders,
		} = {
			oType: "image",
			obsPath: "myhome/h",
			...options,
		};
		const obsPathFinal = `r/${obsPath}`;
		oType = oType.toLowerCase();

		filename = filename || crypto.randomUUID();
		const baseParams = {
			type: oType,
			ver: "2.0",
			name: filename,
		};

		params = { ...baseParams, ...(params || {}) };

		if (!data || data.size === 0) {
			throw new InternalError("ObsError", "No data to send.");
		}
		let headers: Record<string, string> = this.client.request
			.getHeader("POST");
		headers["content-type"] = "application/octet-stream";
		headers["X-Obs-Params"] = Buffer.from(JSON.stringify(params)).toString(
			"base64",
		);

		if (addHeaders) {
			headers = { ...headers, ...addHeaders };
		}

		const response = await this.client.fetch(
			this.prefix + obsPathFinal,
			{ method: "POST", headers, body: data },
		);
		await this.#ensureOk(response, "Object upload failed");

		const objId = response.headers.get("x-obs-oid") ?? "";
		const objHash = response.headers.get("x-obs-hash") ?? "";
		await response.body?.cancel().catch(() => {});
		this.client.log("Obs.uploadObjectForServiceResponse", {
			objId,
			objHash,
			headers: response.headers.toString(),
		});

		return { objId, objHash, headers: response.headers };
	}

	async #fetchObjectForService(options: {
		obsPath: string;
		oid: string;
		addHeaders?: Record<string, string>;
		signal?: AbortSignal;
	}): Promise<Response> {
		let { obsPath, oid, addHeaders, signal } = {
			addHeaders: {},
			...options,
		};
		if (obsPath.includes("{oid}")) {
			obsPath = obsPath.replace("{oid}", oid);
		} else {
			obsPath += "/" + oid;
		}
		let headers: Record<string, string> = this.client.request
			.getHeader("GET");
		headers = { ...headers, ...addHeaders };

		const obsPathFinal = "r/" + obsPath;
		const response = await this.client.fetch(
			this.prefix + obsPathFinal,
			{ method: "GET", headers, signal },
		);
		return await this.#ensureOk(response, "Object download failed", signal);
	}

	async downloadObjectForService(options: {
		obsPath: string;
		oid: string;
		addHeaders?: Record<string, string>;
		signal?: AbortSignal;
	}): Promise<Blob> {
		return (await this.#fetchObjectForService(options)).blob();
	}

	public async uploadMediaByE2EE(options: {
		data: Blob;
		oType: ObjType;
		to: string;
		filename?: string;
		/** Optional thumbnail; encrypted with the same keyMaterial. #103. */
		preview?: Blob;
		/**
		 * Clip length in milliseconds, rounded to an integer for video `DURATION`.
		 * Omitted unless the rounded value is a positive safe integer. Ignored for
		 * other media types. The duration is caller-supplied, not inferred from data.
		 */
		durationMs?: number;
		/** Extra message metadata preserved alongside OBS-managed fields. */
		contentMetadata?: Record<string, string>;
	}): Promise<Message> {
		const {
			data,
			oType,
			to,
			filename,
			preview,
			durationMs,
			contentMetadata,
		} = options;
		const typeSet: {
			image: [string, 1];
			video: [string, 2];
			audio: [string, 3];
			file: [string, 14];
			gif: [string, 1];
		} = {
			"image": ["emi", 1],
			"video": ["emv", 2],
			"audio": ["ema", 3],
			"file": ["emf", 14],
			"gif": ["emi", 1],
		};

		const ext = (filename && filename.split(".").at(-1)) ||
			MimeType[data.type];

		const serviceName = "talk";
		const [obsNamespace, contentType] = typeSet[oType];
		const params: Record<string, string> = { "type": "file" };

		if (oType === "gif") {
			params["cat"] = "original";
		}
		if (!(to[0] === "u" || to[0] === "c")) {
			throw markNeverDispatched(
				new InternalError("ObsError", "Invalid mid"),
			);
		}
		if (data.size === 0) {
			throw markNeverDispatched(
				new InternalError("ObsError", "No data to send."),
			);
		}
		let objId!: string;
		let edataSize = 0;
		let chunks!: Buffer[];
		try {
			let keyMaterial!: string;
			let edata: Blob | null = null;
			let videoDigests: Uint8Array<ArrayBuffer> | null = null;
			{
				let plainBuf: ArrayBuffer | null = await data.arrayBuffer();
				// LINE clients verify videos chunk by chunk while streaming them and
				// refuse to play one tagged over the whole ciphertext (#291).
				const encrypted = await this.client.e2ee.encryptByKeyMaterial(
					Buffer.from(plainBuf),
					undefined,
					oType === "video" ? { chunked: true } : {},
				);
				plainBuf = null;
				keyMaterial = encrypted.keyMaterial;
				if (oType === "video" && encrypted.encryptedData.length > 32) {
					// LINE official clients require the __ud-hash sidecar (concatenated
					// 32-byte SHA-256 digests of each 128 KiB ciphertext chunk) to stream
					// and verify E2EE videos (#291). Compute it before releasing the
					// encrypted buffer so large videos do not stay retained in memory.
					videoDigests = toBodyBytes(
						chunkDigests(
							encrypted.encryptedData.subarray(
								0,
								encrypted.encryptedData.length - 32,
							),
						),
					);
				}
				edata = new Blob([toBodyBytes(encrypted.encryptedData)]);
				edataSize = edata.size;
			}
			const tempId = "reqid-" + crypto.randomUUID();
			const mediaName = filename || "line." + ext;
			({ objId } = await this.uploadObjectForService({
				data: edata,
				oType: "file",
				obsPath: `${serviceName}/${obsNamespace}/${tempId}`,
				params,
				// LINE clients stream a video straight from obs and give up on an
				// object stored as an anonymous application/octet-stream attachment.
				// The LINE app stores it under its file name and video MIME type (#291).
				...(oType === "video"
					? {
						filename: mediaName,
						addHeaders: { "content-type": data.type || "video/mp4" },
					}
					: {}),
			}));
			if (!objId) {
				throw new InternalError(
					"ObsError",
					"Object upload returned no objId",
				);
			}
			// Skip __ud-preview for videos without a preview image: the video itself
			// uses chunked HMAC, so uploading edata as an image preview fails
			// decryption on official clients (#291).
			if (
				oType === "image" || oType === "gif" || (oType === "video" && preview)
			) {
				let previewEdata: Blob;
				if (preview) {
					edata = null;
					let previewBuf: ArrayBuffer | null = await preview.arrayBuffer();
					const enc = await this.client.e2ee.encryptByKeyMaterial(
						Buffer.from(previewBuf),
						Buffer.from(keyMaterial, "base64"),
					);
					previewBuf = null;
					previewEdata = new Blob([toBodyBytes(enc.encryptedData)]);
				} else {
					previewEdata = edata;
				}
				const { objId: objId2 } = await this
					.uploadObjectForService({
						data: previewEdata,
						oType: "file",
						obsPath: `${serviceName}/${obsNamespace}/${objId}__ud-preview`,
						params,
					});
				if (objId !== objId2) {
					// The response headers stay out: they can carry the next access
					// token. Object IDs are no credential; fetching one needs the token.
					throw new InternalError("ObsError", "objId not match", {
						objId,
						previewObjId: objId2,
					});
				}
			}
			edata = null;
			if (videoDigests) {
				await this.uploadObjectForService({
					data: new Blob([videoDigests]),
					oType: "file",
					filename: "hash",
					obsPath: `${serviceName}/${obsNamespace}/${objId}__ud-hash`,
					params,
				});
			}

			chunks = await this.client.e2ee.encryptE2EEMessage(
				to,
				{ keyMaterial, fileName: mediaName },
				contentType,
			);
		} catch (error) {
			// Every staging/upload/encryption step above happens before Talk
			// sendMessage, so no chat message could have been created yet.
			throw markNeverDispatched(error);
		}

		// obs only ever sees the encrypted blob here, so it cannot read the length
		// out of the container the way it does for a plain upload; without this
		// LINE clients render the video as a 0:00 clip.
		const roundedDuration = typeof durationMs === "number"
			? Math.round(durationMs)
			: NaN;
		const durationMetadata: Record<string, string> =
			oType === "video" && Number.isSafeInteger(roundedDuration) &&
				roundedDuration > 0
				? { DURATION: roundedDuration.toString() }
				: {};
		const callerMetadata = { ...contentMetadata };
		// DURATION is managed by the validated durationMs path above. A caller
		// must not inject it for non-video media or bypass its numeric checks.
		// Download routing is likewise derived from the encrypted object/chunks;
		// preserving caller URLs would make receivers bypass E2EE retrieval.
		delete callerMetadata.DURATION;
		delete callerMetadata.DOWNLOAD_URL;
		delete callerMetadata.PREVIEW_URL;
		if (oType === "video") {
			delete callerMetadata.MEDIA_CONTENT_INFO;
		}

		// The LINE app reports a video's ciphertext length without the 32-byte
		// tag; other media keep the historical full length.
		const fileSize = oType === "video" ? edataSize - 32 : edataSize;

		return await this.client.talk.sendMessage({
			to,
			chunks,
			contentType: contentType,
			contentMetadata: {
				...callerMetadata,
				SID: obsNamespace,
				OID: objId,
				FILE_SIZE: fileSize.toString(),
				e2eeVersion: "2",
				// The LINE app marks an E2EE video like this and sends no
				// MEDIA_CONTENT_INFO for it (#291).
				...(oType === "video" ? { e2eeMark: "2", contentType: "2" } : {}),
				...(oType === "image" || oType === "gif")
					? {
						MEDIA_CONTENT_INFO: JSON.stringify(
							{
								category: "original",
								fileSize,
								extension: ext,
								animated: oType == "gif",
							},
						),
					}
					: {},
				...durationMetadata,
			},
		});
	}

	public async downloadMediaByE2EE(
		message: Message,
		signal?: AbortSignal,
	): Promise<File | null> {
		if (!(message.to[0] === "u" || message.to[0] === "c")) {
			throw new InternalError("ObsError", "Invalid mid");
		}
		const { id, contentMetadata, chunks } = message;
		if (!chunks || !chunks.length) {
			return null;
		}
		signal?.throwIfAborted();
		const { keyMaterial, fileName } = await this.client.e2ee
			.decryptE2EEDataMessage(message, false, signal);
		if (typeof keyMaterial !== "string" && !Buffer.isBuffer(keyMaterial)) {
			// Unreachable for messages linejs itself encrypted (it always
			// writes a base64 string); guards the wire boundary explicitly
			// instead of trusting it.
			throw new InternalError(
				"ObsError",
				"message keyMaterial is missing or malformed",
			);
		}
		signal?.throwIfAborted();
		const talkMeta = Buffer.from(JSON.stringify({
			message: Buffer.from(
				writeStruct(
					[[11, 4, id], [15, 27, [12, []]]],
					thrift.TBinaryProtocol,
				),
			).toString("base64"),
		})).toString("base64");
		let rawBytes: ArrayBuffer | null;
		if (
			this.downloadObjectForService ===
				LineObs.prototype.downloadObjectForService
		) {
			const response = await this.#fetchObjectForService({
				oid: contentMetadata.OID,
				obsPath: "talk/" + contentMetadata.SID,
				addHeaders: { "X-Talk-Meta": talkMeta },
				signal,
			});
			signal?.throwIfAborted();
			rawBytes = await abortable(() => response.arrayBuffer(), signal);
		} else {
			const data = await this.downloadObjectForService({
				oid: contentMetadata.OID,
				obsPath: "talk/" + contentMetadata.SID,
				addHeaders: { "X-Talk-Meta": talkMeta },
				signal,
			});
			signal?.throwIfAborted();
			rawBytes = await abortable(() => data.arrayBuffer(), signal);
		}
		signal?.throwIfAborted();
		const encrypted = Buffer.from(rawBytes);
		rawBytes = null;
		const decrypted = await abortable(
			() =>
				this.client.e2ee.decryptByKeyMaterial(
					encrypted,
					keyMaterial,
				),
			signal,
		);
		signal?.throwIfAborted();
		return new File(
			[toBodyBytes(decrypted)],
			typeof fileName === "string" ? fileName : "",
		);
	}
}
