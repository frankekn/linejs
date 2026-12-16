import { assert, test } from "vite-plus/test";
import {
	applyRewrites,
	buildIDL,
	buildRpcCrossRefOverrides,
	findEnumValueLine,
	isR8SyntheticName,
	parseSmaliFile,
	realNameConflicts,
	type SmaliClass,
	verifyMatches,
} from "./extract_thrift.ts";
import {
	computeDiff,
	indexLineThrift,
	type LineThrift,
	resolveRefName,
	TType,
} from "../thrift/sync_thrift.ts";

function makeSmaliStruct(
	name: string,
	fields: Array<{ name: string; ttype: number; fid: number; jvmType?: string }>,
	filePath = `/smali/${name}.smali`,
): SmaliClass {
	return {
		name,
		rawName: `L${name};`,
		modifiers: new Set(["public"]),
		interfaces: [],
		instanceFields: fields.map((f, i) => ({
			name: `f${i}`,
			type: f.jvmType ?? "Ljava/lang/String;",
		})),
		staticFields: [],
		enclosingClinit: {
			tfieldCalls: fields.map(({ name: n, ttype, fid }) => ({ name: n, ttype, fid })),
			enumConstantCalls: [],
			tfieldByStaticField: new Map(),
		},
		filePath,
	};
}

test("isR8SyntheticName catches package-qualified, lowercase, and short uppercase R8 names", () => {
	assert.deepEqual(isR8SyntheticName("a"), true);
	assert.deepEqual(isR8SyntheticName("zg"), true);
	assert.deepEqual(isR8SyntheticName("E7"), true);
	assert.deepEqual(isR8SyntheticName("j12"), true);
	assert.deepEqual(isR8SyntheticName("w85/g"), true);
	assert.deepEqual(isR8SyntheticName("ProductSearchSummary"), false);
	assert.deepEqual(isR8SyntheticName("SquareService_sendMessage_args"), false);
});

test("buildIDL preserves FQCN keys on colliding short names and resolves PublicKeyCredentialCreationOptions", () => {
	const pkBaseFields = [
		{ name: "rp", ttype: TType.STRUCT, fid: 1 },
		{ name: "user", ttype: TType.STRUCT, fid: 2 },
		{ name: "challenge", ttype: TType.STRING, fid: 3 },
		{ name: "pubKeyCredParams", ttype: TType.LIST, fid: 4 },
		{ name: "timeout", ttype: TType.I64, fid: 5 },
		{ name: "excludeCredentials", ttype: TType.SET, fid: 6 },
		{ name: "authenticatorSelection", ttype: TType.STRUCT, fid: 7 },
		{ name: "attestation", ttype: TType.STRING, fid: 8 },
		{ name: "extensions", ttype: TType.STRING, fid: 9 },
	];

	const classes: SmaliClass[] = [
		makeSmaliStruct("w85/g", pkBaseFields, "/smali/w85/g.smali"),
		makeSmaliStruct(
			"other/g",
			[
				{ name: "productId", ttype: TType.STRING, fid: 1 },
				{ name: "price", ttype: TType.I64, fid: 2 },
			],
			"/smali/other/g.smali",
		),
		makeSmaliStruct(
			"x75/m",
			[
				...pkBaseFields.filter((f) => f.fid !== 6 && f.fid !== 8 && f.fid !== 9),
				{ name: "excludeCredentials", ttype: TType.LIST, fid: 6 },
				{ name: "attestation", ttype: TType.STRING, fid: 9 },
				{ name: "hints", ttype: TType.LIST, fid: 10 },
				{ name: "extensions", ttype: TType.STRUCT, fid: 11 },
				{ name: "attestationFormats", ttype: TType.LIST, fid: 12 },
			],
			"/smali/x75/m.smali",
		),
		makeSmaliStruct(
			"com/linecorp/square/protocol/thrift/SquareService$sendMessage_args",
			[{ name: "request", ttype: TType.STRUCT, fid: 1, jvmType: "Lw85/g;" }],
			"/smali/com/linecorp/square/SquareService$sendMessage_args.smali",
		),
	];

	const { idl, pathByStruct, keyByJvmDesc } = buildIDL(classes);

	// All 3 colliding/obfuscated structs stay separate and keep exact .smali paths.
	assert.deepEqual(idl.structs.has("w85/g"), true);
	assert.deepEqual(idl.structs.has("other/g"), true);
	assert.deepEqual(idl.structs.has("x75/m"), true);
	assert.deepEqual(idl.structs.has("SquareService_sendMessage_args"), true);
	assert.deepEqual(pathByStruct.get("w85/g"), "/smali/w85/g.smali");
	assert.deepEqual(pathByStruct.get("other/g"), "/smali/other/g.smali");
	assert.deepEqual(keyByJvmDesc.get("Lw85/g;"), "w85/g");

	// Canonical field ref resolves to FQCN key w85/g rather than bare `g`.
	const sqReqField = idl.structs.get("SquareService_sendMessage_args")!.fields[0];
	assert.deepEqual(sqReqField.typeExpr, { kind: "ref", name: "w85/g" });

	const thrift: LineThrift = {
		PublicKeyCredentialCreationOptions: [
			{ fid: 1, name: "rp", type: TType.STRUCT },
			{ fid: 2, name: "user", type: TType.STRUCT },
			{ fid: 3, name: "challenge", type: TType.STRING },
			{ fid: 4, name: "pubKeyCredParams", type: TType.LIST },
			{ fid: 5, name: "timeout", type: TType.I64 },
			{ fid: 6, name: "excludeCredentials", set: TType.STRING },
			{ fid: 7, name: "authenticatorSelection", type: TType.STRUCT },
			{ fid: 8, name: "attestation", type: TType.STRING },
			{ fid: 9, name: "extensions", type: TType.STRING },
		],
	};

	const mismatches = verifyMatches(idl, thrift, 0.7);
	assert.deepEqual(mismatches.fieldMismatches, []);

	const idx = indexLineThrift(thrift);
	const diff = computeDiff(idl, thrift, idx, {}, 0.7);
	// x75/m lost Stage-2 against w85/g, so it must neither add fields nor become a newType.
	assert.deepEqual(diff.structFieldAdds, []);
	assert.deepEqual(
		diff.newTypes.some((t) => t.canonicalName === "x75/m"),
		false,
	);
	assert.deepEqual(
		diff.newTypes.some((t) => t.canonicalName === "w85/g"),
		false,
	);
	// SquareService_sendMessage_args is a new canonical type whose ref resolves to PublicKeyCredentialCreationOptions.
	const newSq = diff.newTypes.find((t) => t.canonicalName === "SquareService_sendMessage_args");
	assert.isOk(newSq?.structDef);
	assert.deepEqual(newSq!.structDef!.fields[0].typeExpr, {
		kind: "ref",
		name: "PublicKeyCredentialCreationOptions",
	});
});

test("buildRpcCrossRefOverrides uses keyByJvmDesc so colliding short names don't clash", () => {
	const classes: SmaliClass[] = [
		makeSmaliStruct("pkg1/h", [
			{ name: "hwid", ttype: TType.STRING, fid: 1 },
			{ name: "secureMessage", ttype: TType.STRING, fid: 2 },
			{ name: "actionId", ttype: TType.I64, fid: 3 },
		]),
		makeSmaliStruct("pkg2/h", [
			{ name: "productId", ttype: TType.STRING, fid: 1 },
			{ name: "country", ttype: TType.STRING, fid: 2 },
			{ name: "price", ttype: TType.I64, fid: 3 },
		]),
	];
	const { idl, keyByJvmDesc } = buildIDL(classes);
	const thrift: LineThrift = {
		getChatapp_result: [
			{ fid: 1, name: "hwid", type: TType.STRING },
			{ fid: 2, name: "secureMessage", type: TType.STRING },
			{ fid: 3, name: "actionId", type: TType.I64 },
		],
		getProduct_args: [
			{ fid: 1, name: "productId", type: TType.STRING },
			{ fid: 2, name: "country", type: TType.STRING },
			{ fid: 3, name: "price", type: TType.I64 },
		],
	};
	const overrides = buildRpcCrossRefOverrides(
		[
			{
				name: "ChatappService",
				clientClass: "Lpkg/ChatappService$Client;",
				methods: [{ rpcName: "getChatapp", argsClass: "", resultClass: "Lpkg1/h;" }],
			},
			{
				name: "ShopService",
				clientClass: "Lpkg/ShopService$Client;",
				methods: [{ rpcName: "getProduct", argsClass: "Lpkg2/h;", resultClass: "" }],
			},
		],
		thrift,
		idl,
		0.6,
		keyByJvmDesc,
	);
	assert.deepEqual(overrides, {
		"pkg1/h": "getChatapp_result",
		"pkg2/h": "getProduct_args",
	});
});

test("findEnumValueLine stops at the closing brace of the target enum", () => {
	const src = `export const Thrift = {
	FirstEnum: {
		"0": "ZERO",
	},
	EmptyEnum: {},
	SecondEnum: {
		"5": "FIVE",
	},
};
`;
	assert.deepEqual(findEnumValueLine(src, "FirstEnum", 5), null);
	assert.deepEqual(findEnumValueLine(src, "EmptyEnum", 5), null);
	const hit = findEnumValueLine(src, "SecondEnum", 5);
	assert.isOk(hit);
	assert.deepEqual(hit!.line.trim(), '"5": "FIVE",');
});

test("applyRewrites preserves binary: true and resolves struct refs", () => {
	const src = `export const Thrift = {
	Sample: [
		{
			fid: 1,
			name: "keyData",
			type: 11,
			binary: true,
		},
		{
			fid: 2,
			name: "target",
			type: 12,
		},
	],
};
`;
	const classes: SmaliClass[] = [
		makeSmaliStruct("apk/s", [
			{ name: "keyData", ttype: TType.STRING, fid: 1 },
			{ name: "target", ttype: TType.STRUCT, fid: 2, jvmType: "Lapk/u;" },
		]),
		makeSmaliStruct("apk/u", [{ name: "id", ttype: TType.STRING, fid: 1 }]),
	];
	const { idl } = buildIDL(classes);
	const res = applyRewrites(
		src,
		[
			{
				struct: { canonical: "apk/s", linejs: "Sample" },
				apk: { fid: 1, name: "keyData", ttype: TType.STRING },
				linejs: { fid: 1, name: "keyData", ttype: TType.STRING },
				kind: "ttype-differs",
				match: { apk: "apk/s", linejs: "Sample", via: "jaccard", score: 1, shared: 2 },
			},
			{
				struct: { canonical: "apk/s", linejs: "Sample" },
				apk: { fid: 2, name: "target", ttype: TType.STRUCT },
				linejs: { fid: 2, name: "target", ttype: TType.STRUCT },
				kind: "ttype-differs",
				match: { apk: "apk/s", linejs: "Sample", via: "jaccard", score: 1, shared: 2 },
			},
		],
		[],
		idl,
		new Map(),
		new Map([["apk/u", "ResolvedSub"]]),
	);
	assert.deepEqual(res.appliedField, 2);
	assert.deepEqual(res.missed, []);
	assert.isOk(res.src.includes('"binary": true,'));
	assert.isOk(res.src.includes('"struct": "ResolvedSub",'));
});

test("resolveRefName resolves nested list, set, and map element/key refs", () => {
	const enumMap = new Map([["apk/e", "LineEnum"]]);
	const structMap = new Map([["apk/s", "LineStruct"]]);
	const typedefs = new Map();

	assert.deepEqual(
		resolveRefName(
			{ kind: "list", elem: { kind: "ref", name: "apk/s" } },
			enumMap,
			structMap,
			typedefs,
		),
		{ kind: "list", elem: { kind: "ref", name: "LineStruct" } },
	);
	assert.deepEqual(
		resolveRefName(
			{ kind: "set", elem: { kind: "ref", name: "apk/e" } },
			enumMap,
			structMap,
			typedefs,
		),
		{ kind: "set", elem: { kind: "ref", name: "LineEnum" } },
	);
	assert.deepEqual(
		resolveRefName(
			{
				kind: "map",
				key: { kind: "ref", name: "apk/e" },
				value: { kind: "ref", name: "apk/s" },
			},
			enumMap,
			structMap,
			typedefs,
		),
		{
			kind: "map",
			key: { kind: "ref", name: "LineEnum" },
			value: { kind: "ref", name: "LineStruct" },
		},
	);
});

test("parseSmaliFile extracts realName from toString() and blocks conflicting Jaccard pairings", () => {
	const smali = `.class public final Lux7/l3;
.super Ljava/lang/Object;
.field public a:I
.field public b:I
.field public c:Ljava/lang/String;
.method static constructor <clinit>()V
    const-string v0, "displayType"
    const/16 v1, 0x8
    const/4 v2, 0x1
    invoke-direct {v3, v0, v1, v2}, Lvs8/d;-><init>(Ljava/lang/String;BS)V
    const-string v0, "productType"
    const/4 v2, 0x2
    invoke-direct {v3, v0, v1, v2}, Lvs8/d;-><init>(Ljava/lang/String;BS)V
    const-string v0, "refinanceText"
    const/16 v1, 0xb
    const/4 v2, 0x3
    invoke-direct {v3, v0, v1, v2}, Lvs8/d;-><init>(Ljava/lang/String;BS)V
    return-void
.end method
.method public final toString()Ljava/lang/String;
    const-string v1, "PocketMoneyInfoV3(displayType:"
    return-object v1
.end method
`;
	const parsed = parseSmaliFile(smali, "/smali/ux7/l3.smali");
	assert.isOk(parsed);
	assert.deepEqual(parsed!.realName, "PocketMoneyInfoV3");

	const nyRecs = {
		...makeSmaliStruct("im8/t0", [
			{ name: "productList", ttype: TType.LIST, fid: 1 },
			{ name: "offset", ttype: TType.I32, fid: 2 },
			{ name: "totalSize", ttype: TType.I32, fid: 3 },
			{ name: "title", ttype: TType.STRING, fid: 4 },
		]),
		realName: "GetNewYearRecommendationsResponse",
	};

	const { idl, realNameByStruct } = buildIDL([parsed!, nyRecs]);
	assert.deepEqual(realNameByStruct.get("ux7/l3"), "PocketMoneyInfoV3");
	assert.deepEqual(realNameByStruct.get("im8/t0"), "GetNewYearRecommendationsResponse");

	assert.deepEqual(realNameConflicts("PocketMoneyInfoV3", "PocketMoneyInfo"), true);
	assert.deepEqual(realNameConflicts("GetNewYearRecommendationsResponse", "ProductList"), true);
	assert.deepEqual(realNameConflicts("sendMessage_args", "SquareService_sendMessage_args"), false);
	assert.deepEqual(realNameConflicts("VerifyAccountUsingPwdRequest", "Ob1_U"), false);

	const thrift: LineThrift = {
		PocketMoneyInfo: [
			{ fid: 1, name: "assetServiceInfo", type: TType.STRUCT },
			{ fid: 2, name: "displayType", type: TType.I32 },
			{ fid: 3, name: "productType", type: TType.I32 },
			{ fid: 4, name: "refinanceText", type: TType.STRING },
		],
		ProductList: [
			{ fid: 1, name: "productList", list: "ProductDetail" },
			{ fid: 2, name: "offset", type: TType.I32 },
			{ fid: 3, name: "totalSize", type: TType.I32 },
			{ fid: 11, name: "title", type: TType.STRING },
		],
	};

	const mismatches = verifyMatches(idl, thrift, 0.7, {}, realNameByStruct);
	assert.deepEqual(mismatches.fieldMismatches, []);
	const diff = computeDiff(idl, thrift, indexLineThrift(thrift), {}, 0.7, realNameByStruct);
	assert.deepEqual(diff.structFieldAdds, []);
});

test("verifyMatches skips nested-map key-only and untyped nested-container fields", () => {
	const classes: SmaliClass[] = [
		{
			...makeSmaliStruct("mg7/o", [
				{ name: "queryParams", ttype: TType.MAP, fid: 1 },
				{ name: "headers", ttype: TType.MAP, fid: 2 },
				{ name: "expiresAtMillis", ttype: TType.I64, fid: 3 },
			]),
			realName: "GetAccessTokenResponse",
		},
		{
			...makeSmaliStruct("su0/b", [
				{ name: "actionInterval", ttype: TType.I64, fid: 1 },
				{ name: "actionAndConditions", ttype: TType.LIST, fid: 2 },
				{ name: "actionDelay", ttype: TType.I64, fid: 3 },
				{ name: "actionConditions", ttype: TType.LIST, fid: 4 },
			]),
			realName: "BeaconBackgroundNotification",
		},
	];
	const { idl, realNameByStruct } = buildIDL(classes);
	const thrift: LineThrift = {
		GetAccessTokenResponse: [
			{ fid: 1, name: "queryParams", key: TType.STRING },
			{ fid: 2, name: "headers", key: TType.STRING },
			{ fid: 3, name: "expiresAtMillis", type: TType.I64 },
		],
		BeaconBackgroundNotification: [
			{ fid: 1, name: "actionInterval", type: TType.I64 },
			{ fid: 2, name: "actionAndConditions", list: "qm_C34110c" },
			{ fid: 3, name: "actionDelay", type: TType.I64 },
			{ fid: 4, name: "actionConditions" },
		],
	};
	const mismatches = verifyMatches(idl, thrift, 0.7, {}, realNameByStruct);
	assert.deepEqual(mismatches.fieldMismatches, []);
});
