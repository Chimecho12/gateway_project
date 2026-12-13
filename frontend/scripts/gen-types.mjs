// backend/common/schemas 의 JSON Schema 에서 화면용 TypeScript 타입을 만든다(NFR-MAI-02, NFR-MAI-08).
//   node scripts/gen-types.mjs           shared/types/generated/*.ts 를 다시 쓴다
//   node scripts/gen-types.mjs --check   생성물이 스키마와 어긋나면 1 로 끝난다(npm test 가 부른다)
// 생성물은 손으로 고치지 않는다. 스키마를 바꾸면 $id 끝자리 판을 올리고 이 스크립트를 다시 돌린다.
import { readdir, readFile, writeFile, mkdir } from "node:fs/promises";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { compile } from "json-schema-to-typescript";

const here = dirname(fileURLToPath(import.meta.url));
const SCHEMA_DIR = resolve(here, "..", "..", "backend", "common", "schemas");
const OUT_DIR = resolve(here, "..", "shared", "types", "generated");
const SUFFIX = ".schema.json";

function typeName(file) {
  return file
    .slice(0, -SUFFIX.length)
    .split("_")
    .map((p) => p.charAt(0).toUpperCase() + p.slice(1))
    .join("");
}

function banner(file, id) {
  return [
    "/* 생성물: 손으로 고치지 않는다.",
    ` * 원본: backend/common/schemas/${file} (${id})`,
    " * 다시 만들기: cd frontend && npm run gen",
    " */",
  ].join("\n");
}

async function build() {
  const files = (await readdir(SCHEMA_DIR)).filter((f) => f.endsWith(SUFFIX)).sort();
  const out = new Map();
  const index = [];
  for (const file of files) {
    const schema = JSON.parse(await readFile(join(SCHEMA_DIR, file), "utf8"));
    const name = typeName(file);
    const id = schema.$id;
    // 이름은 파일 이름에서 정한다(한국어 제목이 타입 이름이 되지 않게). 제목은 설명으로 남긴다.
    const copy = { ...schema, title: name, description: [schema.title, schema.description].filter(Boolean).join(" / ") };
    delete copy.$id;
    const ts = await compile(copy, name, {
      bannerComment: banner(file, id),
      strictIndexSignatures: true,
      unknownAny: true,
      format: true,
      style: { printWidth: 120, semi: true, singleQuote: false, trailingComma: "all" },
      cwd: SCHEMA_DIR,
    });
    const body = `${ts.trimEnd()}\n\nexport const ${name}SchemaId = ${JSON.stringify(id)} as const;\n`;
    out.set(`${file.slice(0, -SUFFIX.length)}.ts`, body);
    const mod = `./${file.slice(0, -SUFFIX.length)}`;
    index.push(`export type { ${name} } from "${mod}";`, `export { ${name}SchemaId } from "${mod}";`);
  }
  out.set("index.ts", `/* 생성물: 손으로 고치지 않는다. 다시 만들기: cd frontend && npm run gen */\n${index.join("\n")}\n`);
  return out;
}

const check = process.argv.includes("--check");
const files = await build();
let stale = 0;
await mkdir(OUT_DIR, { recursive: true });
for (const [name, body] of files) {
  const path = join(OUT_DIR, name);
  let current = null;
  try {
    current = await readFile(path, "utf8");
  } catch {
    current = null;
  }
  if (current === body) continue;
  if (check) {
    stale += 1;
    console.error(`어긋남: shared/types/generated/${name}`);
  } else {
    await writeFile(path, body, "utf8");
    console.log(`썼음: shared/types/generated/${name}`);
  }
}
if (check && stale) {
  console.error(`스키마와 생성 타입이 ${stale} 곳 어긋난다. cd frontend && npm run gen`);
  process.exit(1);
}
if (check) console.log("생성 타입이 스키마와 같다.");
