import { assertEquals } from "@std/assert";
import { Client } from "./client.ts";

function buildClient(chatMids: string[]) {
	const calls: string[][] = [];
	const base = {
		profile: { mid: "u-self" },
		talk: {
			getAllChatMids: () => Promise.resolve({ memberChatMids: chatMids }),
			getChats: ({ chatMids: mids }: { chatMids: string[] }) => {
				if (mids.length > 100) throw new Error("INVALID_LENGTH");
				calls.push(mids);
				return Promise.resolve({ chats: mids.map((chatMid) => ({ chatMid })) });
			},
		},
	};
	return { client: new Client(base as never), calls };
}

Deno.test("fetchJoinedChats — no joined chats makes no getChats call", async () => {
	const { client, calls } = buildClient([]);
	assertEquals((await client.fetchJoinedChats()).length, 0);
	assertEquals(calls.length, 0);
});

// getChats rejects more than 100 MIDs per request (#265).
Deno.test("fetchJoinedChats — splits more than 100 chats into batches of 100", async () => {
	const mids = Array.from({ length: 250 }, (_, i) => `c-${i}`);
	const { client, calls } = buildClient(mids);
	const chats = await client.fetchJoinedChats();
	assertEquals(
		calls.map((batch) => batch.length),
		[100, 100, 50],
	);
	assertEquals(
		chats.map((chat) => chat.mid),
		mids,
	);
});
