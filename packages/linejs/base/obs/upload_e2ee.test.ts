import { assert, assertEquals, assertRejects } from "@std/assert";
import { Buffer } from "node:buffer";
import { InternalError } from "../core/mod.ts";
import { sendNeverDispatched } from "../core/utils/error.ts";
import { chunkDigests, MEDIA_TAG_CHUNK } from "../e2ee/mod.ts";
import { TalkMessage } from "../../client/features/message/talk.ts";
import { LineObs } from "./mod.ts";

/** Per-call record of (data.size, obsPath, filename, addHeaders) so tests can
 *  assert which blob and headers were uploaded as the main object vs the preview. */
type UploadRecord = {
	size: number;
	obsPath: string;
	filename?: string;
	addHeaders?: Record<string, string>;
};

function fakeClient() {
	const e2eeCalls: {
		rawSize: number;
		keyMaterial?: string;
		chunked?: boolean;
	}[] = [];
	const sendMessageCalls: unknown[] = [];
	return {
		records: [] as UploadRecord[],
		e2eeCalls,
		sendMessageCalls,
		mock: {
			e2ee: {
				encryptByKeyMaterial(
					rawData: Buffer,
					keyMaterial?: Buffer,
					options?: { chunked?: boolean },
				) {
					e2eeCalls.push({
						rawSize: rawData.length,
						keyMaterial: keyMaterial?.toString("base64"),
						chunked: options?.chunked,
					});
					return Promise.resolve({
						keyMaterial: keyMaterial
							? keyMaterial.toString("base64")
							: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
						encryptedData: Buffer.from(
							new Uint8Array(rawData.length + 32),
						),
					});
				},
				encryptE2EEMessage() {
					return Promise.resolve([new Uint8Array()]);
				},
			},
			talk: {
				sendMessage(args: unknown) {
					sendMessageCalls.push(args);
					return Promise.resolve({ id: "m-1" });
				},
			},
		},
	};
}

function makeObs(): {
	obs: LineObs;
	fake: ReturnType<typeof fakeClient>;
} {
	const fake = fakeClient();
	const obs = new LineObs(fake.mock as never);
	// Intercept uploadObjectForService to record what was sent.
	obs.uploadObjectForService = ((opts: {
		data: Blob;
		obsPath: string;
		filename?: string;
		addHeaders?: Record<string, string>;
	}) => {
		fake.records.push({
			size: opts.data.size,
			obsPath: opts.obsPath,
			filename: opts.filename,
			addHeaders: opts.addHeaders,
		});
		return Promise.resolve({
			objId: "OBJ-1",
			headers: new Headers(),
		});
	}) as never;
	return { obs, fake };
}

Deno.test("uploadMediaByE2EE — without preview, legacy: full edata uploaded twice (#103)", async () => {
	const { obs, fake } = makeObs();
	const big = new Blob([new Uint8Array(100_000)]);
	await obs.uploadMediaByE2EE({
		data: big,
		oType: "image",
		to: "u-recipient",
	});
	assertEquals(fake.records.length, 2);
	// Both uploads carry the same (full) encrypted blob:
	assertEquals(fake.records[0].size, fake.records[1].size);
	assert(fake.records[1].obsPath.endsWith("__ud-preview"));
});

Deno.test("uploadMediaByE2EE — with preview, preview upload uses small blob (#103)", async () => {
	const { obs, fake } = makeObs();
	const big = new Blob([new Uint8Array(100_000)]);
	const thumb = new Blob([new Uint8Array(2_000)]);
	await obs.uploadMediaByE2EE({
		data: big,
		oType: "image",
		to: "u-recipient",
		preview: thumb,
	});
	assertEquals(fake.records.length, 2);
	// Main upload ≫ preview upload.
	assert(fake.records[0].size > fake.records[1].size);
	assert(fake.records[1].obsPath.endsWith("__ud-preview"));
	// Main upload did NOT pass a keyMaterial (generated fresh inside);
	// the preview call MUST reuse the returned base64 keyMaterial.
	assertEquals(fake.e2eeCalls.length, 2);
	assertEquals(fake.e2eeCalls[0].keyMaterial, undefined);
	assertEquals(
		fake.e2eeCalls[1].keyMaterial,
		"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
	);
});

Deno.test("uploadMediaByE2EE — file type → no preview upload at all", async () => {
	const { obs, fake } = makeObs();
	const doc = new Blob([new Uint8Array(50_000)]);
	await obs.uploadMediaByE2EE({
		data: doc,
		oType: "file",
		to: "u-recipient",
		filename: "report.pdf",
	});
	assertEquals(fake.records.length, 1);
});

Deno.test("uploadMediaByE2EE — preserves caller message metadata", async () => {
	const { obs, fake } = makeObs();
	await obs.uploadMediaByE2EE({
		data: new Blob([new Uint8Array(10)]),
		oType: "file",
		to: "u-recipient",
		filename: "report.pdf",
		contentMetadata: {
			ENIL_REQUEST_ID: "panel-request-10",
			DURATION: "caller-must-not-inject",
			DOWNLOAD_URL: "https://invalid.example/full",
			PREVIEW_URL: "https://invalid.example/preview",
		},
	});
	assertEquals(sentMetadata(fake).ENIL_REQUEST_ID, "panel-request-10");
	assertEquals(sentMetadata(fake).DURATION, undefined);
	assertEquals(sentMetadata(fake).DOWNLOAD_URL, undefined);
	assertEquals(sentMetadata(fake).PREVIEW_URL, undefined);

	const sent = fake.sendMessageCalls[0] as {
		to: string;
		chunks: Uint8Array[];
		contentMetadata: Record<string, string>;
	};
	let encryptedDownloads = 0;
	let urlFetches = 0;
	const message = new TalkMessage({
		client: {
			base: {
				fetch() {
					urlFetches++;
					return Promise.resolve(new Response(new Blob()));
				},
				obs: {
					downloadMediaByE2EE() {
						encryptedDownloads++;
						return Promise.resolve(new File(["ok"], "report.pdf"));
					},
				},
			},
		} as never,
		raw: {
			id: "m-1",
			to: sent.to,
			from: "u-sender",
			toType: "USER",
			contentType: "FILE",
			contentMetadata: sent.contentMetadata,
			chunks: sent.chunks,
		} as never,
	});
	await message.getData(false);
	await message.getData(true);
	assertEquals(urlFetches, 0);
	assertEquals(encryptedDownloads, 2);
});

/** contentMetadata of the one sendMessage the upload ends with. */
function sentMetadata(
	fake: ReturnType<typeof fakeClient>,
): Record<string, string> {
	assertEquals(fake.sendMessageCalls.length, 1);
	return (fake.sendMessageCalls[0] as {
		contentMetadata: Record<string, string>;
	}).contentMetadata;
}

Deno.test("uploadMediaByE2EE — a video carries its length as DURATION", async () => {
	const { obs, fake } = makeObs();
	await obs.uploadMediaByE2EE({
		data: new Blob([new Uint8Array(1_000)]),
		oType: "video",
		to: "u-recipient",
		durationMs: 4200.4,
		contentMetadata: { DURATION: "caller-must-not-override" },
	});
	assertEquals(sentMetadata(fake).DURATION, "4200");
});

Deno.test("uploadMediaByE2EE — no DURATION when omitted, none on an image", async () => {
	const video = makeObs();
	await video.obs.uploadMediaByE2EE({
		data: new Blob([new Uint8Array(1_000)]),
		oType: "video",
		to: "u-recipient",
		contentMetadata: { DURATION: "caller-must-not-inject" },
	});
	assertEquals(sentMetadata(video.fake).DURATION, undefined);

	const image = makeObs();
	await image.obs.uploadMediaByE2EE({
		data: new Blob([new Uint8Array(1_000)]),
		oType: "image",
		to: "u-recipient",
		durationMs: 4200,
		contentMetadata: { DURATION: "caller-must-not-inject" },
	});
	assertEquals(sentMetadata(image.fake).DURATION, undefined);
});

Deno.test("uploadMediaByE2EE — a non-positive or non-finite duration is dropped", async () => {
	for (const durationMs of [0, -1, NaN, Infinity]) {
		const { obs, fake } = makeObs();
		await obs.uploadMediaByE2EE({
			data: new Blob([new Uint8Array(1_000)]),
			oType: "video",
			to: "u-recipient",
			durationMs,
			contentMetadata: { DURATION: "caller-must-not-inject" },
		});
		assertEquals(sentMetadata(fake).DURATION, undefined);
	}
});

Deno.test("uploadMediaByE2EE — rounded zero and unsafe durations are omitted", async () => {
	for (
		const durationMs of [
			0.1,
			0.49,
			Number.MIN_VALUE,
			-Infinity,
			Number.MAX_SAFE_INTEGER + 1,
			1e21,
			Number.MAX_VALUE,
		]
	) {
		const { obs, fake } = makeObs();
		await obs.uploadMediaByE2EE({
			data: new Blob(["video"]),
			oType: "video",
			to: "u-recipient",
			durationMs,
		});
		assertEquals(
			sentMetadata(fake).DURATION,
			undefined,
			`durationMs=${durationMs}`,
		);
	}
});

Deno.test("uploadMediaByE2EE — rounds valid durations to positive integer milliseconds", async () => {
	for (
		const [durationMs, expected] of [[0.5, "1"], [1, "1"], [4200.5, "4201"], [
			Number.MAX_SAFE_INTEGER,
			"9007199254740991",
		]] as const
	) {
		const { obs, fake } = makeObs();
		await obs.uploadMediaByE2EE({
			data: new Blob(["video"]),
			oType: "video",
			to: "u-recipient",
			durationMs,
		});
		assertEquals(sentMetadata(fake).DURATION, expected);
	}
});

Deno.test("uploadMediaByE2EE — duration does not change non-video metadata", async () => {
	for (const oType of ["audio", "file", "image", "gif"] as const) {
		const withDuration = makeObs();
		const withoutDuration = makeObs();
		const options = { data: new Blob(["media"]), oType, to: "u-recipient" };
		await withDuration.obs.uploadMediaByE2EE({ ...options, durationMs: 4200 });
		await withoutDuration.obs.uploadMediaByE2EE(options);
		assertEquals(
			sentMetadata(withDuration.fake),
			sentMetadata(withoutDuration.fake),
		);
	}
});

Deno.test("uploadMediaByE2EE — video duration preserves encrypted preview and message metadata", async () => {
	const { obs, fake } = makeObs();
	await obs.uploadMediaByE2EE({
		data: new Blob([new Uint8Array(1000)], { type: "video/mp4" }),
		oType: "video",
		to: "c-group",
		filename: "clip.mp4",
		preview: new Blob([new Uint8Array(20)]),
		durationMs: 4200,
	});
	const metadata = sentMetadata(fake);
	assertEquals(metadata, {
		SID: "emv",
		OID: "OBJ-1",
		FILE_SIZE: "1000",
		e2eeVersion: "2",
		DURATION: "4200",
		e2eeMark: "2",
		contentType: "2",
	});
	assertEquals(
		fake.records.map((record) => record.size),
		[1032, 52, 32],
	);
	assert(fake.records[0].obsPath.startsWith("talk/emv/reqid-"));
	assertEquals(fake.records[1].obsPath, "talk/emv/OBJ-1__ud-preview");
	assertEquals(fake.records[2].obsPath, "talk/emv/OBJ-1__ud-hash");
	assertEquals(fake.records[2].filename, "hash");
	assertEquals(
		fake.e2eeCalls[1].keyMaterial,
		"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
	);
	const message = fake.sendMessageCalls[0] as {
		to: string;
		contentType: number;
		chunks: Uint8Array[];
	};
	assertEquals(message.to, "c-group");
	assertEquals(message.contentType, 2);
	assertEquals(message.chunks, [new Uint8Array()]);
});

Deno.test("uploadObjectForService — single-slash URL and non-2xx throws ObsError", async () => {
	const urls: string[] = [];
	let status = 201;
	const obs = new LineObs({
		log() {},
		request: { getHeader: () => ({}) },
		fetch(url: string) {
			urls.push(url);
			return Promise.resolve(
				new Response(null, {
					status,
					headers: status === 201 ? { "x-obs-oid": "oid-ok" } : {},
				}),
			);
		},
	} as never);

	const ok = await obs.uploadObjectForService({
		data: new Blob([new Uint8Array([1, 2, 3])]),
		obsPath: "talk/emi/reqid-1",
	});
	assertEquals(urls[0], "https://obs.line-apps.com/r/talk/emi/reqid-1");
	assertEquals(ok.objId, "oid-ok");

	status = 403;
	await assertRejects(
		() =>
			obs.uploadObjectForService({
				data: new Blob([new Uint8Array([1, 2, 3])]),
				obsPath: "talk/emi/reqid-2",
			}),
		Error,
		"Object upload failed: HTTP 403",
	);
});

Deno.test("uploadMediaByE2EE — empty objId throws ObsError instead of calling sendMessage", async () => {
	const { obs, fake } = makeObs();
	obs.uploadObjectForService = (() =>
		Promise.resolve({
			objId: "",
			objHash: "",
			headers: new Headers(),
		})) as never;
	await assertRejects(
		() =>
			obs.uploadMediaByE2EE({
				data: new Blob([new Uint8Array(16)]),
				oType: "image",
				to: "u-recipient",
			}),
		Error,
		"Object upload returned no objId",
	);
	assertEquals(fake.sendMessageCalls.length, 0);
});

// LINE clients refuse to play a video whose tag covers the whole ciphertext;
// they expect the chunked video tag (#291). Thumbnails and other media keep
// the whole-ciphertext tag.
Deno.test("uploadMediaByE2EE — only the video itself gets the chunked tag", async () => {
	for (const oType of ["image", "gif", "audio", "file", "video"] as const) {
		const { obs, fake } = makeObs();
		await obs.uploadMediaByE2EE({
			data: new Blob([new Uint8Array(10)]),
			oType,
			to: "u-recipient",
			preview: oType === "audio" || oType === "file"
				? undefined
				: new Blob(["thumb"]),
		});
		assertEquals(
			fake.e2eeCalls[0].chunked,
			oType === "video" ? true : undefined,
			oType,
		);
		for (const call of fake.e2eeCalls.slice(1)) {
			assertEquals(call.chunked, undefined, `${oType} preview`);
		}
	}
});

// Official clients cannot stream a video stored as an anonymous
// application/octet-stream attachment; the LINE app stores it under its file
// name and video MIME type (#291). Other media keep the old upload.
Deno.test("uploadMediaByE2EE — a video is stored under its name and MIME type", async () => {
	const { obs, fake } = makeObs();
	await obs.uploadMediaByE2EE({
		data: new Blob([new Uint8Array(10)], { type: "video/quicktime" }),
		oType: "video",
		to: "u-user",
		filename: "clip.mov",
	});
	assertEquals(fake.records[0].filename, "clip.mov");
	assertEquals(fake.records[0].addHeaders, {
		"content-type": "video/quicktime",
	});
	assertEquals(fake.records[1].obsPath, "talk/emv/OBJ-1__ud-hash");
	assertEquals(fake.records[1].filename, "hash");
	assertEquals(fake.records[1].addHeaders, undefined);

	const withPreview = makeObs();
	await withPreview.obs.uploadMediaByE2EE({
		data: new Blob([new Uint8Array(10)], { type: "video/quicktime" }),
		oType: "video",
		to: "u-user",
		filename: "clip.mov",
		preview: new Blob([new Uint8Array(8)]),
	});
	assertEquals(
		withPreview.fake.records[1].obsPath,
		"talk/emv/OBJ-1__ud-preview",
	);
	assertEquals(withPreview.fake.records[1].filename, undefined);
	assertEquals(withPreview.fake.records[1].addHeaders, undefined);
	assertEquals(withPreview.fake.records[2].obsPath, "talk/emv/OBJ-1__ud-hash");
	assertEquals(withPreview.fake.records[2].filename, "hash");

	const untyped = makeObs();
	await untyped.obs.uploadMediaByE2EE({
		data: new Blob([new Uint8Array(10)]),
		oType: "video",
		to: "u-user",
		filename: "clip.mp4",
	});
	assertEquals(untyped.fake.records[0].addHeaders, {
		"content-type": "video/mp4",
	});

	for (const oType of ["image", "gif", "audio", "file"] as const) {
		const other = makeObs();
		await other.obs.uploadMediaByE2EE({
			data: new Blob([new Uint8Array(10)], { type: "image/png" }),
			oType,
			to: "u-user",
			filename: "a.png",
		});
		assertEquals(other.fake.records[0].filename, undefined, oType);
		assertEquals(other.fake.records[0].addHeaders, undefined, oType);
		assertEquals(
			other.fake.records.some((record) => record.obsPath.endsWith("__ud-hash")),
			false,
			oType,
		);
		assertEquals(sentMetadata(other.fake).e2eeMark, undefined, oType);
	}
});

// The preview upload answering a different object ID used to put every
// response header into the error, and those can carry the next access token.
Deno.test("uploadMediaByE2EE — an object ID mismatch names no response headers", async () => {
	const nextAccess = "NEXT-ACCESS-MARKER";
	const { obs, fake } = makeObs();
	obs.uploadObjectForService = ((opts: { data: Blob; obsPath: string }) => {
		fake.records.push({ size: opts.data.size, obsPath: opts.obsPath });
		return Promise.resolve({
			objId: `OBJ-${fake.records.length}`,
			headers: new Headers({ "x-line-next-access": nextAccess }),
		});
	}) as never;

	const error = await assertRejects(
		() =>
			obs.uploadMediaByE2EE({
				data: new Blob([new Uint8Array(1_000)]),
				oType: "image",
				to: "u-recipient",
			}),
		InternalError,
	);

	assertEquals(error.name, "ObsError");
	assert(!error.message.includes(nextAccess));
	assert(!JSON.stringify(error.data).includes(nextAccess));
	assertEquals(error.data, { objId: "OBJ-1", previewObjId: "OBJ-2" });
	assertEquals(fake.records.length, 2);
	assertEquals(fake.sendMessageCalls.length, 0);
});

Deno.test("uploadMediaByE2EE — a video without preview skips __ud-preview and uploads __ud-hash (#291)", async () => {
	const { obs, fake } = makeObs();
	await obs.uploadMediaByE2EE({
		data: new Blob([new Uint8Array(64)], { type: "video/mp4" }),
		oType: "video",
		to: "u-user",
		filename: "clip.mp4",
	});
	assertEquals(fake.e2eeCalls.length, 1);
	assertEquals(
		fake.records.some((record) => record.obsPath.endsWith("__ud-preview")),
		false,
	);
	assertEquals(fake.records.length, 2);
	assertEquals(fake.records[1].obsPath, "talk/emv/OBJ-1__ud-hash");
	assertEquals(fake.records[1].filename, "hash");
});

Deno.test("uploadMediaByE2EE — __ud-hash carries 128 KiB ciphertext chunk SHA-256 digests (#291)", async () => {
	const { obs } = makeObs();
	const ciphertext = new Uint8Array(MEDIA_TAG_CHUNK + 500);
	for (let i = 0; i < ciphertext.length; i++) {
		ciphertext[i] = (i * 31) & 0xff;
	}
	const tagged = new Uint8Array(ciphertext.length + 32);
	tagged.set(ciphertext, 0);
	tagged.fill(0xaa, ciphertext.length);

	(
		obs as unknown as {
			client: { e2ee: { encryptByKeyMaterial: () => Promise<unknown> } };
		}
	).client.e2ee.encryptByKeyMaterial = () =>
		Promise.resolve({
			keyMaterial: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
			encryptedData: Buffer.from(tagged),
		});

	const uploaded: {
		obsPath: string;
		oType: string;
		filename?: string;
		bytes: Buffer;
	}[] = [];
	obs.uploadObjectForService = (async (opts: {
		data: Blob;
		oType: string;
		obsPath: string;
		filename?: string;
	}) => {
		uploaded.push({
			obsPath: opts.obsPath,
			oType: opts.oType,
			filename: opts.filename,
			bytes: Buffer.from(await opts.data.arrayBuffer()),
		});
		return {
			objId: "OBJ-HASH",
			objHash: "",
			headers: new Headers(),
		};
	}) as never;

	await obs.uploadMediaByE2EE({
		data: new Blob([new Uint8Array(MEDIA_TAG_CHUNK + 500)], {
			type: "video/mp4",
		}),
		oType: "video",
		to: "u-user",
		filename: "multi.mp4",
	});

	assertEquals(uploaded.length, 2);
	assertEquals(uploaded[1].obsPath, "talk/emv/OBJ-HASH__ud-hash");
	assertEquals(uploaded[1].oType, "file");
	assertEquals(uploaded[1].filename, "hash");
	assertEquals(uploaded[1].bytes, chunkDigests(Buffer.from(ciphertext)));
	assertEquals(uploaded[1].bytes.length, 64);
});

Deno.test("uploadMediaByE2EE — restriction codes across main, preview, and __ud-hash preserve code, scrub body, and mark never dispatched", async () => {
	const signedUrl = "https://obs.line-apps.com/secret?sig=LEAK";
	for (
		const [failStep, code] of [
			[0, "EXCESSIVE_ACCESS"],
			[1, "ABUSE_BLOCK"],
			[2, "BANNED"],
		] as const
	) {
		let call = 0;
		const sendCalls: unknown[] = [];
		const obs = new LineObs({
			request: { getHeader: () => ({}) },
			log() {},
			fetch: () => {
				const idx = call++;
				if (idx === failStep) {
					return Promise.resolve(
						new Response(`<html>${code} ${signedUrl}</html>`, { status: 429 }),
					);
				}
				return Promise.resolve(
					new Response(null, {
						status: 201,
						headers: { "x-obs-oid": "OBJ-1" },
					}),
				);
			},
			e2ee: {
				encryptByKeyMaterial(raw: Buffer, km?: Buffer) {
					return Promise.resolve({
						keyMaterial: km?.toString("base64") ??
							"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
						encryptedData: Buffer.alloc(raw.length + 32, 1),
					});
				},
				encryptE2EEMessage() {
					return Promise.resolve([Buffer.from([1])]);
				},
			},
			talk: {
				sendMessage(arg: unknown) {
					sendCalls.push(arg);
					return Promise.resolve({ id: "m-1" });
				},
			},
		} as never);

		const error = await assertRejects(
			() =>
				obs.uploadMediaByE2EE({
					data: new Blob([new Uint8Array(64)], { type: "video/mp4" }),
					oType: "video",
					to: "u-recipient",
					filename: "clip.mp4",
					preview: new Blob([new Uint8Array(16)]),
				}),
			InternalError,
		);
		assertEquals(error.data.code, code);
		assertEquals(error.data.status, 429);
		assert(!error.message.includes(signedUrl));
		assert(!JSON.stringify(error.data).includes(signedUrl));
		assertEquals(sendNeverDispatched(error), true);
		assertEquals(sendCalls.length, 0);
	}
});

Deno.test("uploadMediaByE2EE — pre-sendMessage failures are neverDispatched while sendMessage errors stay uncertain", async () => {
	for (
		const stage of [
			"main",
			"preview",
			"mismatch",
			"hash",
			"chunks",
		] as const
	) {
		const { obs, fake } = makeObs();
		let uploadIndex = 0;
		obs.uploadObjectForService = ((opts: { obsPath: string }) => {
			const idx = uploadIndex++;
			if (
				(stage === "main" && idx === 0) ||
				(stage === "preview" && opts.obsPath.endsWith("__ud-preview")) ||
				(stage === "hash" && opts.obsPath.endsWith("__ud-hash"))
			) {
				return Promise.reject(new InternalError("ObsError", `${stage} failed`));
			}
			return Promise.resolve({
				objId: stage === "mismatch" && idx === 1 ? "OBJ-OTHER" : "OBJ-1",
				objHash: "",
				headers: new Headers(),
			});
		}) as never;
		if (stage === "chunks") {
			(
				obs as unknown as {
					client: { e2ee: { encryptE2EEMessage: () => Promise<never> } };
				}
			).client.e2ee.encryptE2EEMessage = () =>
				Promise.reject(new Error("encrypt chunks failed"));
		}

		const error = await assertRejects(() =>
			obs.uploadMediaByE2EE({
				data: new Blob([new Uint8Array(64)], { type: "video/mp4" }),
				oType: "video",
				to: "u-recipient",
				filename: "clip.mp4",
				preview: new Blob([new Uint8Array(16)]),
			})
		);
		assertEquals(sendNeverDispatched(error), true, stage);
		assertEquals(fake.sendMessageCalls.length, 0, stage);
	}

	const uncertain = makeObs();
	(
		uncertain.obs as unknown as {
			client: { talk: { sendMessage: () => Promise<never> } };
		}
	).client.talk.sendMessage = () =>
		Promise.reject(new Error("talk network lost"));
	const sendErr = await assertRejects(() =>
		uncertain.obs.uploadMediaByE2EE({
			data: new Blob([new Uint8Array(64)], { type: "video/mp4" }),
			oType: "video",
			to: "u-recipient",
			filename: "clip.mp4",
		})
	);
	assertEquals(sendNeverDispatched(sendErr), false);
});

Deno.test("uploadMediaByE2EE — strips caller MEDIA_CONTENT_INFO on video uploads", async () => {
	const { obs, fake } = makeObs();
	await obs.uploadMediaByE2EE({
		data: new Blob([new Uint8Array(64)], { type: "video/mp4" }),
		oType: "video",
		to: "u-recipient",
		filename: "clip.mp4",
		contentMetadata: {
			MEDIA_CONTENT_INFO: "stale",
			CUSTOM_TAG: "keep",
		},
	});
	const meta = sentMetadata(fake);
	assertEquals(meta.MEDIA_CONTENT_INFO, undefined);
	assertEquals(meta.CUSTOM_TAG, "keep");
});

Deno.test("uploadMediaByE2EE — rejects empty blobs before encrypting and marks neverDispatched", async () => {
	for (const oType of ["video", "image"] as const) {
		const { obs, fake } = makeObs();
		const error = await assertRejects(
			() =>
				obs.uploadMediaByE2EE({
					data: new Blob([]),
					oType,
					to: "u-recipient",
					filename: oType === "video" ? "empty.mp4" : "empty.png",
				}),
			InternalError,
			"No data to send.",
		);
		assertEquals(sendNeverDispatched(error), true, oType);
		assertEquals(fake.e2eeCalls.length, 0, oType);
		assertEquals(fake.records.length, 0, oType);
		assertEquals(fake.sendMessageCalls.length, 0, oType);
	}
});
