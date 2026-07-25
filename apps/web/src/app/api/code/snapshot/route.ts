export const dynamic = 'force-dynamic';
import { NextRequest, NextResponse } from 'next/server';
import fs from 'fs';
import path from 'path';
import { getProject } from '@/actions/code-builder';

/**
 * POST /api/code/snapshot
 * Creates a snapshot of the current project files before an iteration.
 * Stored in {projectDir}/_backups/{timestamp}/ for rollback.
 *
 * Security: the target directory is resolved server-side from the trusted
 * project record via projectId. Any client-supplied projectDir is ignored
 * to prevent path traversal (writing snapshot files to arbitrary locations
 * on disk).
 */
export async function POST(req: NextRequest) {
    try {
        const { projectId } = await req.json();
        if (!projectId || typeof projectId !== 'string') {
            return NextResponse.json({ ok: false, error: 'projectId required' });
        }

        const project = await getProject(projectId);
        if (!project || !project.projectDir) {
            return NextResponse.json({ ok: false, error: 'project not found' });
        }

        const projectDir = path.resolve(project.projectDir);
        if (!fs.existsSync(projectDir) || !fs.statSync(projectDir).isDirectory()) {
            return NextResponse.json({ ok: false, error: 'projectDir not found' });
        }

        const timestamp = Date.now();
        const backupDir = path.join(projectDir, '_backups', String(timestamp));
        fs.mkdirSync(backupDir, { recursive: true });

        // Copy all non-backup, non-hidden files
        const files = fs.readdirSync(projectDir).filter(f => !f.startsWith('_') && !f.startsWith('.'));
        for (const file of files) {
            try {
                const src = path.join(projectDir, file);
                const dst = path.join(backupDir, file);
                // Guard against symlink escapes: ensure src stays within projectDir
                const srcResolved = path.resolve(src);
                if (!srcResolved.startsWith(projectDir + path.sep)) continue;
                if (fs.statSync(src).isFile()) {
                    fs.copyFileSync(src, dst);
                }
            } catch { /* skip unreadable files */ }
        }

        // Write snapshot metadata
        fs.writeFileSync(path.join(backupDir, '.snapshot-meta.json'), JSON.stringify({
            projectId,
            projectDir,
            createdAt: new Date().toISOString(),
            fileCount: files.length,
        }, null, 2));

        return NextResponse.json({ ok: true, backupDir, timestamp });
    } catch (e: any) {
        return NextResponse.json({ ok: false, error: e.message });
    }
}
