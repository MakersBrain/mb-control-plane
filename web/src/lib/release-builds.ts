// Keep one key per operator intent, including reloads and ambiguous responses.
export function releaseBuildIntent(storage: Pick<Storage, 'getItem' | 'setItem'>, scope: string, uuid = () => crypto.randomUUID()): string {
	const key = `mb:release-build:${scope}`;
	const existing = storage.getItem(key);
	if (existing) return existing;
	const id = uuid();
	storage.setItem(key, id);
	return id;
}

export function completeReleaseBuildIntent(storage: Pick<Storage, 'removeItem'>, scope: string) {
	storage.removeItem(`mb:release-build:${scope}`);
}

export function buildPresentation(status: string, conclusion?: string | null) {
	if (status !== 'completed') return { label: status === 'in_progress' ? 'Building' : 'Queued', tone: 'in_flight' };
	if (conclusion === 'success') return { label: 'Build complete', tone: 'ready' };
	if (conclusion === 'cancelled') return { label: 'Cancelled', tone: 'retained' };
	return { label: 'Build failed', tone: 'failed' };
}
