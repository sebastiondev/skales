export const dynamic = 'force-dynamic';
import { NextRequest, NextResponse } from 'next/server';
import { spawn } from 'child_process';
import path from 'path';
import os from 'os';
import fs from 'fs';

const DATA_DIR      = process.env.SKALES_DATA_DIR || path.join(os.homedir(), '.skales-data');
const WORKSPACE_DIR = path.join(DATA_DIR, 'workspace');

function resolveOpenPath(raw: string): string {
    // Special sentinel: open the Skales data directory
    if (raw === '__DATA_DIR__')  return DATA_DIR;
    if (raw === '__WORKSPACE__') return WORKSPACE_DIR;

    // Relative workspace/ or files/ paths → resolve to workspace dir
    if (/^workspace[\\/]/i.test(raw)) {
        return path.join(DATA_DIR, raw);
    }
    if (/^files[\\/]/i.test(raw)) {
        return path.join(WORKSPACE_DIR, raw);
    }

    // Tilde expansion
    if (raw.startsWith('~/')) {
        return path.join(os.homedir(), raw.slice(2));
    }

    // Absolute path — use as-is
    return raw;
}

/**
 * Validate a resolved path before handing it to the OS opener.
 *
 * This endpoint is intended to reveal folders (or files within them) in the
 * OS file manager. Without validation, an attacker who can reach the local
 * API (e.g. via a malicious page's fetch to 127.0.0.1, an XSS in the app,
 * or a compromised tool call from the agent) could pass a path such as
 * `/Applications/Calculator.app` — on macOS, `open` will launch that app,
 * and on Linux `xdg-open` will execute `.desktop` files. That converts a
 * "reveal in Finder" helper into arbitrary application launch.
 *
 * Rules enforced:
 *   1. The path must exist on disk (no launching by MIME/URI handlers).
 *   2. Symlinks are resolved (realpath) to prevent link-based escapes.
 *   3. macOS `.app` bundles are rejected — these are executable.
 *   4. `.desktop` / `.command` / `.exe` / `.bat` / `.ps1` / `.sh` files are
 *      rejected regardless of directory (would be executed by the opener).
 */
function validateResolvedPath(resolved: string): { ok: true; real: string; isDir: boolean } | { ok: false; error: string; status: number } {
    let real: string;
    let stat: fs.Stats;
    try {
        real = fs.realpathSync(resolved);
        stat = fs.statSync(real);
    } catch {
        return { ok: false, error: 'path does not exist', status: 404 };
    }

    const isDir = stat.isDirectory();
    if (!isDir && !stat.isFile()) {
        return { ok: false, error: 'not a regular file or directory', status: 400 };
    }

    const lower = real.toLowerCase();
    // Reject macOS application bundles — `open` would launch them.
    if (lower.endsWith('.app') || lower.includes('.app/')) {
        return { ok: false, error: 'application bundles cannot be opened via this endpoint', status: 400 };
    }
    // Reject known executable / launcher file types (Linux .desktop, Windows
    // scripts, macOS .command, shell scripts). Even when the file exists,
    // these are executed rather than "revealed" by the platform opener.
    const blockedExt = ['.desktop', '.command', '.exe', '.bat', '.cmd', '.ps1', '.sh', '.msi', '.scr', '.vbs', '.js', '.jar', '.appimage'];
    if (!isDir && blockedExt.some(ext => lower.endsWith(ext))) {
        return { ok: false, error: 'file type is not allowed', status: 400 };
    }

    return { ok: true, real, isDir };
}

export async function POST(req: NextRequest) {
    try {
        const { path: folderPath } = await req.json();
        if (!folderPath || typeof folderPath !== 'string') {
            return NextResponse.json({ error: 'path required' }, { status: 400 });
        }

        const resolved = resolveOpenPath(folderPath);
        const check = validateResolvedPath(resolved);
        if (!check.ok) {
            return NextResponse.json({ error: check.error }, { status: check.status });
        }
        const { real, isDir } = check;

        if (process.platform === 'win32') {
            // On Windows: use /select to reveal a file, or open the folder directly.
            const args = isDir ? [real] : ['/select,', real];
            spawn('explorer', args, { detached: true, stdio: 'ignore' }).unref();
        } else if (process.platform === 'darwin') {
            // Use `-R` (reveal in Finder) for files so we never launch them
            // with their default application handler.
            const args = isDir ? [real] : ['-R', real];
            spawn('open', args, { detached: true, stdio: 'ignore' }).unref();
        } else {
            // Linux: only open directories. `xdg-open` on a file would launch
            // it with the associated application, which we don't want here.
            if (!isDir) {
                return NextResponse.json({ error: 'only directories can be opened on this platform' }, { status: 400 });
            }
            spawn('xdg-open', [real], { detached: true, stdio: 'ignore' }).unref();
        }

        return NextResponse.json({ success: true, resolved: real });
    } catch (err: any) {
        return NextResponse.json({ error: err?.message || 'Failed to open folder' }, { status: 500 });
    }
}
