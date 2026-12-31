import type React from "react";
import { useContext, useEffect, useState } from "react";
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

const megabytes = (bytes: number): string => `${(bytes / 1048576).toFixed(1)} MB`;

export const Replays: React.FC = () => {
	const staff = useContext(GlobalContext)?.user?.isStaff ?? false;
	const [replays, setReplays] = useState<Replay[]>();
	const [failed, setFailed] = useState(false);
	const [search, setSearch] = useState("");

	useEffect(() => {
		callApi("/Replay")
			.then((response) => (response.ok ? response.json() : Promise.reject()))
			.then((json: Replay[]) => setReplays(json))
			.catch(() => setFailed(true));
	}, []);

	if (failed) {
		return "Replays are not available.";
	}
	if (!replays) {
		return "Loading...";
	}

	const shown = replays.filter(
		(replay) =>
			!search ||
			`${replay.roundId}`.startsWith(search) ||
			replay.mapName?.toLowerCase().includes(search.toLowerCase()),
	);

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
					{shown.map((replay) => (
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
		</div>
	);
};
