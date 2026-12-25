import { assertEquals, assertStrictEquals } from "@std/assert";
import type { Message } from "@frankekn/linejs-types";
import type { Client } from "../../client.ts";
import { TalkMessage } from "./talk.ts";

function message(raw: Partial<Message>): TalkMessage {
	return new TalkMessage({ client: {} as Client, raw: raw as Message });
}

Deno.test("TalkMessage.isEdited — never edited", () => {
	assertEquals(message({ text: "hi" }).isEdited, false);
	assertEquals(message({ text: "hi", updatedTime: 0 }).isEdited, false);
	assertEquals(message({ text: "hi", updatedTime: 0n }).isEdited, false);
	assertEquals(
		message({ text: "hi", contentMetadata: { e2eeVersion: "2" } }).isEdited,
		false,
	);
});

Deno.test("TalkMessage.isEdited — edit operation metadata", () => {
	const m = message({
		id: "1234567890123456789",
		contentMetadata: {
			e2eeVersion: "2",
			EDITED: "true",
			UPDATED_TIME: "1787927539000",
		},
	});
	assertEquals(m.isEdited, true);
	assertEquals(m.updatedTime, 1787927539000);
});

Deno.test("TalkMessage.isEdited — updatedTime field", () => {
	assertEquals(
		message({ text: "hi", updatedTime: 1700000000000 }).isEdited,
		true,
	);
	assertEquals(
		message({ text: "hi", updatedTime: 1700000000000n }).isEdited,
		true,
	);
});

// Messages fetched from the message box (getRecentMessagesV2 and friends) carry
// only UPDATED_TIME — no EDITED flag and no `updatedTime` field. Shape taken
// from a live getRecentMessagesV2 response.
Deno.test("TalkMessage.isEdited — message box metadata (UPDATED_TIME only)", () => {
	const m = message({
		id: "1234567890123456789",
		contentMetadata: { UPDATED_TIME: "1788432321630" },
	});
	assertEquals(m.isEdited, true);
	assertEquals(m.updatedTime, 1788432321630);
});

Deno.test("TalkMessage.getStickerURL — animated with and without a sound", () => {
	const file = (STKOPT?: string) =>
		message({
			contentType: "STICKER",
			contentMetadata: { STKID: "1", ...(STKOPT ? { STKOPT } : {}) },
		}).getStickerURL().split("/").at(-1);
	assertEquals(
		[undefined, "S", "A", "AS"].map(file),
		[
			"sticker.png",
			"sticker.png",
			"sticker_animation.png",
			"sticker_animation.png",
		],
	);
});

Deno.test("TalkMessage.updatedTime", () => {
	assertEquals(message({ text: "hi" }).updatedTime, null);
	assertEquals(message({ text: "hi", updatedTime: 0 }).updatedTime, null);
	assertEquals(
		message({ text: "hi", updatedTime: 1700000000000 }).updatedTime,
		1700000000000,
	);
	assertEquals(
		message({
			updatedTime: 1700000000000,
			contentMetadata: { UPDATED_TIME: "1787927539000" },
		}).updatedTime,
		1787927539000,
	);
});

function makeClient() {
	const chatCheckedCalls: unknown[] = [];
	const client = {
		base: {
			profile: { mid: "u-self" },
			getReqseq: () => Promise.resolve(1),
			talk: {
				sendChatChecked(opts: unknown) {
					chatCheckedCalls.push(opts);
					return Promise.resolve({});
				},
			},
		},
	} as never as Client;
	return { client, chatCheckedCalls };
}

function makeRaw(
	opts: { to: string; from: string; toType: string; id?: string },
) {
	return {
		id: opts.id ?? "msg-1",
		to: opts.to,
		from: opts.from,
		toType: opts.toType,
		contentType: "NONE",
		contentMetadata: {},
		text: "hi",
	} as never;
}

Deno.test("read marks the group chat itself as read for received group messages", async () => {
	const { client, chatCheckedCalls } = makeClient();
	const msg = new TalkMessage({
		client,
		raw: makeRaw({ to: "g-group", from: "u-them", toType: "GROUP" }),
	});
	await msg.read();
	assertEquals(chatCheckedCalls[0], {
		chatMid: "g-group",
		lastMessageId: "msg-1",
		seq: 1,
	});
});

Deno.test("read keeps 1:1 behavior (counterpart mid) for received DMs", async () => {
	const { client, chatCheckedCalls } = makeClient();
	const msg = new TalkMessage({
		client,
		raw: makeRaw({ to: "u-self", from: "u-them", toType: "USER" }),
	});
	await msg.read();
	assertEquals(chatCheckedCalls[0], {
		chatMid: "u-them",
		lastMessageId: "msg-1",
		seq: 1,
	});
});

function captureSend(raw: Record<string, unknown> = {}) {
	const sent: Record<string, unknown>[] = [];
	const client = {
		base: {
			profile: { mid: "u-self" },
			talk: {
				sendMessage(opts: Record<string, unknown>) {
					sent.push(opts);
					return Promise.resolve({});
				},
			},
		},
	} as never as Client;
	const msg = new TalkMessage({
		client,
		raw: {
			...(makeRaw({
				to: "g-group",
				from: "u-them",
				toType: "GROUP",
			}) as object),
			...raw,
		} as never,
	});
	return { msg, sent };
}

// send(object) used to forward only `to` and `e2ee`, so the text, content
// type, metadata, reply target and location were all dropped.
Deno.test("send forwards the given content", async () => {
	const { msg, sent } = captureSend();
	const location = {
		title: "here",
		address: "addr",
		latitude: 1,
		longitude: 2,
	};

	await msg.send({
		text: "hello",
		contentType: "STICKER",
		contentMetadata: { STKID: "1" },
		relatedMessageId: "msg-0",
		location: location as never,
	});

	assertEquals(sent, [
		{
			to: "g-group",
			text: "hello",
			contentType: "STICKER",
			contentMetadata: { STKID: "1" },
			relatedMessageId: "msg-0",
			location,
			e2ee: undefined,
		},
	]);
});

// send("text") used to call reply(), so it quoted the message.
Deno.test("send(string) sends a plain message, not a reply", async () => {
	const { msg, sent } = captureSend();

	await msg.send("hello");

	assertStrictEquals(sent[0]!.text, "hello");
	assertStrictEquals(sent[0]!.relatedMessageId, undefined);
});

Deno.test("reply forwards the content type and quotes the message", async () => {
	const { msg, sent } = captureSend();

	await msg.reply({ contentType: "STICKER", contentMetadata: { STKID: "1" } });

	assertStrictEquals(sent[0]!.contentType, "STICKER");
	assertEquals(sent[0]!.contentMetadata, { STKID: "1" });
	assertStrictEquals(sent[0]!.relatedMessageId, "msg-1");
});

// talk.sendMessage retries encrypted on an E2EE error only while `e2ee` is
// unset. reply() always passed a boolean, so that retry never ran.
Deno.test("reply leaves e2ee unset for a plain message and keeps an explicit choice", async () => {
	const plain = captureSend();
	await plain.msg.reply("hi");
	assertStrictEquals(plain.sent[0]!.e2ee, undefined);

	const encrypted = captureSend({ chunks: ["a", "b"] });
	await encrypted.msg.reply("hi");
	await encrypted.msg.reply({ text: "hi", e2ee: false });
	assertStrictEquals(encrypted.sent[0]!.e2ee, true);
	assertStrictEquals(encrypted.sent[1]!.e2ee, false);
});
