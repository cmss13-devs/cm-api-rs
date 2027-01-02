import type React from "react";
import { useContext, useEffect, useState } from "react";
import { useDebounce } from "use-debounce";
import { apiPath, callApi } from "../helpers/api";
import { GlobalContext } from "../types/global";

type Replay = {
	roundId: number;
	file: string;
	url: string | null;
	mapName: string | null;
	size: number;
	modified: number;
	live: boolean;
};

type ReplayPage = {
	replays: Replay[];
	more: boolean;
};

const viewerPath = import.meta.env.VITE_REPLAY_VIEWER || "/replay-viewer/";

const viewerLink = (replay: Replay, staff: boolean): string => {
	const params = new URLSearchParams({
		replay: replay.url ?? `${apiPath}/Replay/${replay.file}`,
	});
	if (staff) {
		params.set("unseal", `${apiPath}/Replay/Unseal`);
	}
	if (replay.live) {
		params.set("tick", "last");
	}
	return `${viewerPath}?${params.toString()}`;
};

const megabytes = (bytes: number): string =>
	`${(bytes / 1048576).toFixed(1)} MB`;

const fetchPage = (search: string, before?: number): Promise<ReplayPage> => {
	const params = new URLSearchParams();
	if (search) {
		params.set("q", search);
	}
	if (before !== undefined) {
		params.set("before", `${before}`);
	}
	const query = params.toString();
	return callApi(`/Replay${query ? `?${query}` : ""}`).then((response) =>
		response.ok ? response.json() : Promise.reject(),
	);
};

export const Replays: React.FC = () => {
	const staff = useContext(GlobalContext)?.user?.isStaff ?? false;
	const [replays, setReplays] = useState<Replay[]>();
	const [more, setMore] = useState(false);
	const [loadingMore, setLoadingMore] = useState(false);
	const [failed, setFailed] = useState(false);
	const [search, setSearch] = useState("");
	const [debouncedSearch] = useDebounce(search, 300);

	useEffect(() => {
		let current = true;
		fetchPage(debouncedSearch)
			.then((page) => {
				if (current) {
					setReplays(page.replays);
					setMore(page.more);
				}
			})
			.catch(() => current && setFailed(true));
		return () => {
			current = false;
		};
	}, [debouncedSearch]);

	const loadMore = () => {
		const last = replays?.[replays.length - 1];
		if (!last) {
			return;
		}
		setLoadingMore(true);
		fetchPage(debouncedSearch, last.roundId)
			.then((page) => {
				setReplays((shown) => [...(shown ?? []), ...page.replays]);
				setMore(page.more);
			})
			.catch(() => setFailed(true))
			.finally(() => setLoadingMore(false));
	};

	if (failed) {
		return "Replays are not available.";
	}
	if (!replays) {
		return "Loading...";
	}

	return (
		<div className="flex flex-col gap-3">
			<div className="flex flex-row gap-3 justify-between">
				<div className="text-sm text-gray-400">
					Replays are available once the next round begins.
					{staff && " Staff see the current round and can follow along."}
				</div>
				<input
					placeholder="Round ID or map"
					value={search}
					onChange={(ev) => setSearch(ev.currentTarget.value.trim())}
				/>
			</div>
			<table>
				<thead>
					<tr>
						<th>Round</th>
						<th>Map</th>
						<th>Recorded</th>
						<th>Size</th>
						<th />
					</tr>
				</thead>
				<tbody>
					{replays.map((replay) => (
						<tr key={replay.file}>
							<td>
								{replay.roundId}
								{replay.live && <span className="text-red-400"> (live)</span>}
							</td>
							<td>{replay.mapName ?? "Unknown"}</td>
							<td>{new Date(replay.modified * 1000).toLocaleString()}</td>
							<td>{megabytes(replay.size)}</td>
							<td>
								<a
									href={viewerLink(replay, staff)}
									target="_blank"
									rel="noreferrer"
									className="underline"
								>
									View
								</a>
							</td>
						</tr>
					))}
				</tbody>
			</table>
			{replays.length === 0 && (
				<div className="text-gray-400">No replays match.</div>
			)}
			{more && (
				<button
					type="button"
					onClick={loadMore}
					disabled={loadingMore}
					className="self-center border border-[#3f3f3f] rounded p-2 cursor-pointer disabled:opacity-50"
				>
					{loadingMore ? "Loading..." : "Load more"}
				</button>
			)}
		</div>
	);
};
