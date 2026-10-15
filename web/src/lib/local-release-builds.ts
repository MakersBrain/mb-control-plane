export type LocalReleaseBuild = {
	id: string;
	source: 'local';
	workspace: string;
	status: string;
	snapshot_digest: string | null;
	base_commit: string | null;
	dirty: boolean | null;
	release_id: string | null;
	error: string | null;
	created_at: string;
	updated_at: string;
};

export type LocalReleaseBuilds = {
	configured: boolean;
	workspace: string;
	repository: string;
	builds: LocalReleaseBuild[];
};

export function canBuildRelease(roles: readonly string[] = []) {
	return roles.some((role) => role === 'technical_admin' || role === 'release_operator');
}

export function localBuildPresentation(status: string) {
	switch (status) {
		case 'queued': return { label: 'Queued', tone: 'in_flight', active: true };
		case 'snapshotting': return { label: 'Saving source snapshot', tone: 'in_flight', active: true };
		case 'building': return { label: 'Building', tone: 'in_flight', active: true };
		case 'checking': return { label: 'Checking release', tone: 'in_flight', active: true };
		case 'ready': return { label: 'Release added', tone: 'ready', active: false };
		case 'failed': return { label: 'Build failed', tone: 'failed', active: false };
		default: return { label: 'Needs attention', tone: 'failed', active: true };
	}
}

// Unknown states block another build until the server can provide a known outcome.
export function canStartLocalBuild(configured: boolean, roles: readonly string[], builds: LocalReleaseBuild[], busy: boolean, refreshError: string) {
	return configured && canBuildRelease(roles) && !busy && !refreshError && !builds.some((build) => localBuildPresentation(build.status).active);
}
