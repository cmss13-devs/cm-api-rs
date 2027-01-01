import type React from "react";
import { useCallback, useContext, useEffect, useRef, useState } from "react";
import { callApi } from "../helpers/api";
import { saveRecapImage } from "../helpers/recapImage";
import { GlobalContext } from "../types/global";
import type { AuthentikError } from "../types/authentik";
import type { Count, RecapResponse } from "../types/recap";
import "./recap.css";

type Theme = "green" | "red" | "amber";
type Slide = { title: string; theme?: Theme; cover?: boolean; body: React.ReactNode };

const number = (value: number) => value.toLocaleString("en-US");
const plural = (value: number, one: string, many = `${one}s`) =>
  value === 1 ? one : many;

/** Hours once there is at least one, otherwise minutes */
const duration = (minutes: number) => {
  if (minutes < 60) return `${minutes} min`;
  const hours = Math.floor(minutes / 60);
  return `${number(hours)} ${plural(hours, "hour")}`;
};

const hoursAndMinutes = (minutes: number) =>
  minutes < 60
    ? `${minutes} min`
    : `${Math.floor(minutes / 60)}h ${minutes % 60}m`;

/** Shortens to whole words */
const shorten = (text: string, length: number) =>
  text.length > length
    ? `${text.slice(0, length).replace(/\s+\S*$/, "")}...`
    : text;

const Big = (props: { before: string; value: string; after: React.ReactNode }) => (
  <>
    <h2>{props.before}</h2>
    <div className="recap-big">{props.value}</div>
    <div className="recap-after">{props.after}</div>
  </>
);

const Facts = ({ items }: { items: [string, string][] }) => (
  <div className="recap-facts">
    {items.map(([value, label]) => (
      <div key={label}>
        <strong>{value}</strong>
        {label}
      </div>
    ))}
  </div>
);

const Bars = (props: { rows: Count[]; format?: (value: number) => string }) => {
  const max = Math.max(...props.rows.map((row) => row.count), 1);
  return (
    <div className="recap-bars">
      {props.rows.flatMap((row) => [
        <span key={`${row.name}-name`}>{row.name}</span>,
        <div
          key={`${row.name}-bar`}
          className="recap-bar"
          style={{ width: `${(100 * row.count) / max}%` }}
        />,
        <span key={`${row.name}-count`}>
          {(props.format ?? number)(row.count)}
        </span>,
      ])}
    </div>
  );
};

const inRound = (roundId: number | null) =>
  roundId === null ? "" : ` in round ${roundId}`;

/** Pages with nothing to show for this player are left out */
const buildSlides = (recap: RecapResponse): Slide[] => {
  const slides: Slide[] = [
    {
      title: "",
      cover: true,
      body: (
        <>
          <div className="recap-logo" />
          <div className="recap-big">RECAP</div>
          <div className="recap-after">{recap.ckey}</div>
        </>
      ),
    },
  ];

  if (recap.minutesAlive > 0) {
    slides.push({
      title: "Time served",
      body: (
        <>
          <Big
            before="You have been alive for"
            value={duration(recap.minutesAlive)}
            after={`That's longer than ${Math.floor(recap.aheadOfPercent)}% of players.`}
          />
          <Facts items={[[duration(recap.minutesGhosting), "spent watching as a ghost"]]} />
        </>
      ),
    });
  }

  if (recap.topRoles.length > 0) {
    slides.push({
      title: "Most played roles",
      body: (
        <>
          <h2>Your most played role is {recap.topRoles[0].name}.</h2>
          <Bars rows={recap.topRoles} format={duration} />
        </>
      ),
    });
  }

  if (recap.deaths > 0) {
    const facts: [string, string][] = [
      [number(recap.damageTaken), "damage taken"],
      [number(recap.steps), "steps walked"],
    ];
    if (recap.longestLife) {
      facts.push([
        hoursAndMinutes(recap.longestLife.minutesAlive),
        `longest life${inRound(recap.longestLife.roundId)}`,
      ]);
    }
    slides.push({
      title: "Casualties",
      theme: "red",
      body: (
        <>
          <Big
            before="You have died"
            value={number(recap.deaths)}
            after={`${plural(recap.deaths, "time")}.`}
          />
          <Facts items={facts} />
        </>
      ),
    });
  }

  if (recap.topCauses.length > 0) {
    const area = recap.deadliestArea;
    slides.push({
      title: "Causes of death",
      theme: "red",
      body: (
        <>
          <h2>What killed you</h2>
          <Bars rows={recap.topCauses} />
          {area && (
            <div className="recap-note">
              Deadliest place: {area.area}
              {area.map && `, ${area.map}`} ({number(area.count)}{" "}
              {plural(area.count, "death")})
            </div>
          )}
        </>
      ),
    });
  }

  if (recap.kills > 0) {
    const facts: [string, string][] = [
      [number(recap.teamKills), "on your own side"],
    ];
    if (recap.deaths > 0) {
      facts.push([(recap.kills / recap.deaths).toFixed(2), "kills per death"]);
    }
    slides.push({
      title: "Kills",
      theme: "amber",
      body: (
        <>
          <Big
            before="You have killed"
            value={number(recap.kills)}
            after={`${plural(recap.kills, "player")}.`}
          />
          <Facts items={facts} />
        </>
      ),
    });
  }

  if (recap.topWeapons.length > 0) {
    slides.push({
      title: "How you killed",
      theme: "amber",
      body: (
        <>
          <h2>Your deadliest: {recap.topWeapons[0].name}</h2>
          <Bars rows={recap.topWeapons} />
        </>
      ),
    });
  }

  if (recap.mostKills) {
    const life = recap.mostKills;
    slides.push({
      title: "Most kills before dying",
      theme: "amber",
      body: (
        <>
          <Big
            before={life.mobName}
            value={`${number(life.kills)} ${plural(life.kills, "kill")}`}
            after={`${life.role ? `as ${life.role}` : ""}${inRound(life.roundId)}`.trim()}
          />
          {life.cause && (
            <div className="recap-note">Cause of death: {life.cause}</div>
          )}
        </>
      ),
    });
  }

  if (recap.medals > 0) {
    const medal = recap.latestMedal;
    slides.push({
      title: "Medals",
      body: (
        <>
          <Big
            before="You have been awarded"
            value={number(recap.medals)}
            after={`${plural(recap.medals, "medal")}.`}
          />
          {medal?.citation && (
            <div className="recap-note">
              Latest: {medal.medalType}
              {medal.recipientName && `, to ${medal.recipientName}`}
              <br />
              {`"${shorten(medal.citation, 160)}"`}
            </div>
          )}
        </>
      ),
    });
  }

  const summary = (
    [
      [recap.minutesAlive, duration(recap.minutesAlive), "alive"],
      [recap.minutesGhosting, duration(recap.minutesGhosting), "as a ghost"],
      [recap.deaths, number(recap.deaths), plural(recap.deaths, "death")],
      [recap.kills, number(recap.kills), plural(recap.kills, "kill")],
      [
        recap.mostKills?.kills ?? 0,
        number(recap.mostKills?.kills ?? 0),
        "most kills before dying",
      ],
      [recap.medals, number(recap.medals), plural(recap.medals, "medal")],
    ] as [number, string, string][]
  ).filter(([value]) => value > 0);

  if (summary.length > 1) {
    const favourites = [
      recap.topRoles[0] && `Most played: ${recap.topRoles[0].name}`,
      recap.topWeapons[0] && `Deadliest with: ${recap.topWeapons[0].name}`,
      recap.topCauses[0] && `Killed most by: ${recap.topCauses[0].name}`,
    ].filter(Boolean);
    slides.push({
      title: `${recap.ckey}'s totals`,
      body: (
        <>
          <div className="recap-summary">
            {summary.map(([, value, label]) => (
              <div key={label}>
                <strong>{value}</strong>
                {label}
              </div>
            ))}
          </div>
          <div className="recap-note">
            {favourites.map((line) => (
              <div key={line}>{line}</div>
            ))}
          </div>
        </>
      ),
    });
  }

  return slides;
};

export const Recap: React.FC = () => {
  const [recap, setRecap] = useState<RecapResponse | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [current, setCurrent] = useState(0);
  const [saving, setSaving] = useState(false);
  const container = useRef<HTMLDivElement>(null);
  const screen = useRef<HTMLElement>(null);
  const global = useContext(GlobalContext);

  useEffect(() => {
    const fetchRecap = async () => {
      try {
        const response = await callApi("/Recap/Mine");
        if (!response.ok) {
          const err: AuthentikError = await response.json();
          throw new Error(err.message || "Failed to fetch your recap");
        }
        setRecap(await response.json());
      } catch (err) {
        setError(err instanceof Error ? err.message : "Failed to load recap");
      }
    };

    fetchRecap();
  }, []);

  const slides = recap ? buildSlides(recap) : [];
  const count = slides.length;

  const step = useCallback(
    (by: number) => {
      if (count) setCurrent((now) => (now + by + count) % count);
    },
    [count]
  );

  useEffect(() => {
    const onKey = (event: KeyboardEvent) => {
      if (event.key === "ArrowRight") step(1);
      if (event.key === "ArrowLeft") step(-1);
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [step]);

  if (error) {
    return <div className="text-red-400">Error: {error}</div>;
  }

  if (!recap) {
    return <div>Loading your CM Recap...</div>;
  }

  const slide = slides[current];

  const saveImage = async () => {
    if (!screen.current || saving) return;
    setSaving(true);
    try {
      await saveRecapImage(
        screen.current,
        `cm-recap-${recap.ckey}-${current + 1}.png`
      );
    } catch (err) {
      console.error("Failed to save recap image:", err);
      global?.updateAndShowToast("Could not save the image.");
    } finally {
      setSaving(false);
    }
  };

  return (
    <div className="recap" ref={container}>
      <section
        ref={screen}
        className={`recap-screen ${slide.theme ?? "green"}`}>
        <header style={slide.cover ? { visibility: "hidden" } : undefined}>
          <span>{slide.title}</span>
          <div className="recap-logo" />
        </header>
        <main className={slide.cover ? "recap-cover" : undefined}>
          {slide.body}
        </main>
        <footer>
          <span>CM Recap: {recap.ckey}, all time</span>
          <span>cm-ss13.com</span>
        </footer>
      </section>

      <div className="recap-controls">
        <button type="button" onClick={() => step(-1)}>
          Previous
        </button>
        <span>
          {current + 1} / {count}
        </span>
        <button type="button" onClick={() => step(1)}>
          Next
        </button>
        <button type="button" onClick={saveImage} disabled={saving}>
          {saving ? "Saving..." : "Save image"}
        </button>
        {document.fullscreenEnabled && (
          <button
            type="button"
            className="hidden md:block"
            onClick={() => container.current?.requestFullscreen()}
          >
            Fullscreen
          </button>
        )}
      </div>
    </div>
  );
};
