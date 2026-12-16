/**
 * @description Use to generate service from `ThriftRenameParser.def`
 * Warning: messy code
 */
import { fileURLToPath } from "node:url";
import { Thrift as _Thrift } from "../../packages/types/thrift.ts";

type ThriftField = {
	fid: number;
	name: string;
	binary?: boolean;
	type?: number;
	struct?: string;
	list?: string | number;
	set?: string | number;
	map?: string | number;
	key?: number;
};

type ThriftDict = Record<string, ThriftField[] | Record<string, string>>;

export function main(
	Thrift: ThriftDict = _Thrift,
	path?: string,
) {
	const argList: string[] = [];
	const structList: string[] = [];
	const result = [`
    import * as LINETypes from "@frankekn/linejs-types"
    import type { NestedArray } from "../mod.ts";
    function map<V>(
        call: (value: V) => NestedArray | number,
        value: Record<string, V> | undefined | null,
    ): Record<string, NestedArray | number> {
        const tMap: Record<string, NestedArray | number> = {};
        // for...in over null/undefined iterates nothing, exactly as before.
        const source = value ?? {};
        for (const key in source) {
            const e = source[key];
            tMap[key] = call(e);
        }
        return tMap;
    }
    export type PartialDeep<T> = {
        [P in keyof T]?: T[P] extends Array<infer U> ? Array<PartialDeep<U>>
            : T[P] extends ReadonlyArray<infer UU> ? ReadonlyArray<PartialDeep<UU>>
            : PartialDeep<T[P]>;
    };
    `];

	Object.keys(Thrift).forEach((e) => {
		if (e.endsWith("_args")) {
			argList.push(e);
		}
	});
	function isExist(name: string) {
		return typeof (Thrift[name]) !== "undefined";
	}
	function isStruct(name: string) {
		addStruct(name);
		return Array.isArray(Thrift[name]);
	}

	function addStruct(name: string) {
		if (!structList.includes(name) && !argList.includes(name)) {
			structList.push(name);
			result.push(struct(name));
		}
	}
	function field(data: ThriftField): string {
		if (typeof data.type !== "undefined") {
			return data.binary
				? `[${data.type}, ${data.fid}, param.${data.name} as string | Buffer | undefined]`
				: `[${data.type}, ${data.fid}, param.${data.name}]`;
		} else if (typeof data.struct !== "undefined" && isExist(data.struct)) {
			return isStruct(data.struct)
				? `[12, ${data.fid}, ${data.struct}(param.${data.name})]`
				: `[8, ${data.fid}, ${data.struct}(param.${data.name})]`;
		} else if (typeof data.list === "number") {
			return `[15, ${data.fid}, [${data.list}, param.${data.name}]]`;
		} else if (typeof data.list === "string" && isExist(data.list)) {
			return isStruct(data.list)
				? `[15, ${data.fid}, [12, param.${data.name}&&(param.${data.name}).map(e=>${data.list}(e))]]`
				: `[15, ${data.fid}, [8, param.${data.name}&&(param.${data.name}).map(e=>${data.list}(e))]]`;
		} else if (typeof data.set === "number") {
			return `[14, ${data.fid}, [${data.set}, param.${data.name}]]`;
		} else if (typeof data.set === "string" && isExist(data.set)) {
			return isStruct(data.set)
				? `[14, ${data.fid}, [12, param.${data.name}&&(param.${data.name}).map(e=>${data.set}(e))]]`
				: `[14, ${data.fid}, [8, param.${data.name}&&(param.${data.name}).map(e=>${data.set}(e))]]`;
		} else if (
			typeof data.map === "number" && typeof data.key === "number"
		) {
			return `[13, ${data.fid}, [${data.key}, ${data.map}, param.${data.name}]]`;
		} else if (
			typeof data.map === "string" && typeof data.key === "number" &&
			isExist(data.map)
		) {
			return isStruct(data.map)
				? `[13, ${data.fid}, [${data.key}, 12, map(${data.map}, param.${data.name})]]`
				: `[13, ${data.fid}, [${data.key}, 8, map(${data.map}, param.${data.name})]]`;
		}
		return ``;
	}
	function struct(name: string): string {
		const fields = Thrift[name];
		if (isStruct(name) && Array.isArray(fields)) {
			return (`
    export function ${name}(param?: PartialDeep<LINETypes.${name}> | undefined): NestedArray {
        return typeof param === "undefined" ? [] : [
            ${
				fields
					.map((e) => field(e))
					.join(",\n        ")
			}
        ]
    }`);
		} else {
			return (`
    export function ${name}(param: LINETypes.${name} | undefined): LINETypes.${name}&number | undefined {
        return typeof param === "string" ? LINETypes.enums.${name}[param] : param
    }`);
		}
	}

	const args = argList.map((e) => struct(e));

	let src = result.join("") + args.join("");
	if (src.includes("as string | Buffer | undefined")) {
		src = src.replace(
			`import * as LINETypes from "@frankekn/linejs-types"`,
			`import * as LINETypes from "@frankekn/linejs-types"\n    import type { Buffer } from "node:buffer";`,
		);
	}

	Deno.writeTextFileSync(
		path || fileURLToPath(import.meta.resolve(
			"../../packages/linejs/base/thrift/readwrite/struct.ts",
		)),
		src,
	);
}

if (import.meta.main) {
	main();
}
