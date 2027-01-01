export type Count = { name: string; count: number };

export type Life = {
  mobName: string;
  role: string | null;
  cause: string | null;
  roundId: number | null;
  kills: number;
  minutesAlive: number;
};

export type RecapResponse = {
  ckey: string;
  minutesAlive: number;
  minutesGhosting: number;
  aheadOfPercent: number;
  topRoles: Count[];
  deaths: number;
  topCauses: Count[];
  deadliestArea: { area: string; map: string | null; count: number } | null;
  steps: number;
  damageTaken: number;
  mostKills: Life | null;
  longestLife: Life | null;
  kills: number;
  teamKills: number;
  topWeapons: Count[];
  medals: number;
  latestMedal: {
    medalType: string | null;
    recipientName: string | null;
    citation: string | null;
    roundId: number | null;
  } | null;
};
