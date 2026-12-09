// 세 화면(admin: 관리 대시보드, pathctl: 경로 관제 대시보드, termui: 업무 단말 화면)을 한 번에 만든다.
// 산출물 dist/ 는 control(관리망, /ui/admin/·/ui/pathctl/)과 pathmon(/ui/pathctl/), 업무 단말 화면 서버(lab.terminal.termui, /)가 정적 파일로 낸다.
// 개발 서버는 127.0.0.1 에만 묶고, /v1 과 관리 API /admin/<자원>(정본 경로) 은 control(8087)로, /api 는 업무 단말 화면 서버(8090)로 넘긴다
// (어느 쪽에도 CORS 가 없다). /admin/ 자체는 개발 서버의 관리 대시보드 화면이라 자원 이름이 붙은 경로만 넘긴다.
import { resolve } from "node:path";
import react from "@vitejs/plugin-react";
import { defineConfig } from "vitest/config";

const root = import.meta.dirname;

export default defineConfig({
  root,
  base: "./",
  plugins: [react()],
  server: {
    host: "127.0.0.1",
    port: 5173,
    strictPort: true,
    fs: { strict: true, allow: [root] },
    proxy: {
      "/v1": { target: process.env.N2SF_CONTROL_URL ?? "http://127.0.0.1:8087", changeOrigin: false },
      "^/admin/(policy|dlp-scope|destinations|approvals|pathmon|observations|records|evidence|audit|experiments)(/|\\?|$)": {
        target: process.env.N2SF_CONTROL_URL ?? "http://127.0.0.1:8087",
        changeOrigin: false,
      },
      "/api": { target: process.env.N2SF_TERMUI_URL ?? "http://127.0.0.1:8090", changeOrigin: false },
    },
  },
  preview: { host: "127.0.0.1", port: 4173, strictPort: true },
  build: {
    outDir: "dist",
    emptyOutDir: true,
    sourcemap: false,
    rolldownOptions: {
      input: {
        admin: resolve(root, "admin/index.html"),
        pathctl: resolve(root, "pathctl/index.html"),
        termui: resolve(root, "termui/index.html"),
      },
    },
  },
  test: {
    environment: "jsdom",
    include: ["tests/**/*.test.{ts,tsx}"],
    setupFiles: ["tests/setup.ts"],
    restoreMocks: true,
    testTimeout: 20000,
  },
});
