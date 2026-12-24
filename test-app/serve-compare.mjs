import { createServer } from "node:http";
import { readFile } from "node:fs/promises";
import { join, extname } from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = fileURLToPath(new URL(".", import.meta.url));

const MIME = {
  ".html": "text/html",
  ".js": "application/javascript",
  ".css": "text/css",
  ".json": "application/json",
};

const comparePage = `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>Voidshield — Original vs Protected</title>
  <style>
    * { margin: 0; padding: 0; box-sizing: border-box; }
    body { font-family: system-ui; background: #0a0a0a; color: #e0e0e0; }
    .header { text-align: center; padding: 1.5rem; background: #111; border-bottom: 1px solid #333; }
    .header h1 { font-size: 1.4rem; color: #fff; margin-bottom: 0.5rem; }
    .header p { color: #888; font-size: 0.9rem; }
    .frames { display: flex; height: calc(100vh - 100px); }
    .frame { flex: 1; display: flex; flex-direction: column; }
    .frame:first-child { border-right: 2px solid #e94560; }
    .label { text-align: center; padding: 0.5rem; font-weight: 600; font-size: 0.95rem; }
    .label.original { background: #1a2e1a; color: #00ff88; }
    .label.protected { background: #2e1a1a; color: #e94560; }
    iframe { flex: 1; border: none; background: #0a0a0a; }
  </style>
</head>
<body>
  <div class="header">
    <h1>Voidshield Side-by-Side Comparison</h1>
    <p>Both apps should behave identically — the protected version has obfuscated code</p>
  </div>
  <div class="frames">
    <div class="frame">
      <div class="label original">ORIGINAL (No Protection)</div>
      <iframe src="/original/index.html"></iframe>
    </div>
    <div class="frame">
      <div class="label protected">PROTECTED (Voidshield)</div>
      <iframe src="/protected/index.html"></iframe>
    </div>
  </div>
</body>
</html>`;

const server = createServer(async (req, res) => {
  const url = new URL(req.url, "http://localhost");
  let filePath;

  if (url.pathname === "/" || url.pathname === "/index.html") {
    res.writeHead(200, { "Content-Type": "text/html" });
    res.end(comparePage);
    return;
  }

  if (url.pathname.startsWith("/original/")) {
    filePath = join(__dirname, "dist-original", url.pathname.slice("/original/".length));
  } else if (url.pathname.startsWith("/protected/")) {
    filePath = join(__dirname, "dist", url.pathname.slice("/protected/".length));
  } else {
    res.writeHead(404);
    res.end("Not found");
    return;
  }

  try {
    const data = await readFile(filePath);
    const ext = extname(filePath);
    res.writeHead(200, { "Content-Type": MIME[ext] || "application/octet-stream" });
    res.end(data);
  } catch {
    res.writeHead(404);
    res.end("Not found");
  }
});

server.listen(4173, () => {
  console.log("Comparison server running at http://localhost:4173");
  console.log("  /               — Side-by-side comparison");
  console.log("  /original/      — Unprotected build");
  console.log("  /protected/     — Voidshield-protected build");
});
