import { createServer } from 'http';
import { readFileSync, existsSync } from 'fs';
import { join, extname } from 'path';

const DIST = join(import.meta.dirname, 'dist-v10');
const KEY_DIR = join(DIST, '.voidshield');

const MIME = {
  '.html': 'text/html',
  '.js': 'application/javascript',
  '.css': 'text/css',
  '.json': 'application/json',
  '.bin': 'application/octet-stream',
};

const server = createServer((req, res) => {
  const url = new URL(req.url, 'http://localhost');

  if (url.pathname.startsWith('/__voidshield/key/')) {
    const buildId = url.pathname.split('/').pop();
    const keyFile = join(KEY_DIR, `${buildId}.bin`);
    if (existsSync(keyFile)) {
      const key = readFileSync(keyFile);
      res.writeHead(200, {
        'Content-Type': 'application/octet-stream',
        'Cache-Control': 'no-store',
      });
      res.end(key);
      console.log(`  KEY served: ${buildId} (${key.length} bytes)`);
      return;
    }
    res.writeHead(404);
    res.end('Key not found');
    return;
  }

  let filePath = join(DIST, url.pathname === '/' ? 'index.html' : url.pathname);
  if (!existsSync(filePath)) {
    res.writeHead(404);
    res.end('Not found');
    return;
  }

  const ext = extname(filePath);
  res.writeHead(200, { 'Content-Type': MIME[ext] || 'application/octet-stream' });
  res.end(readFileSync(filePath));
});

server.listen(8767, () => {
  console.log('v10 server running at http://localhost:8767');
  console.log(`Key directory: ${KEY_DIR}`);
});
