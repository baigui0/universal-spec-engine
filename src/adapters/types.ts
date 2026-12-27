export type AdapterStatus = "verified" | "not_applicable" | "failed";

export interface AdapterQuery {
  readonly ecosystem: string;
  readonly name: string;
  readonly version?: string | undefined;
}

export type AdapterFinding<TData> =
  | {
      readonly status: "verified";
      readonly data: TData;
      readonly fetchedAt: string;
      readonly sourceUrl: string;
    }
  | {
      readonly status: "not_applicable";
      readonly reason: string;
    }
  | {
      readonly status: "failed";
      readonly errorCode: string;
      readonly message: string;
    };

export interface ResearchAdapter<TData = unknown> {
  readonly id: string;
  readonly supportedEcosystems: readonly string[];
  supports(query: AdapterQuery): boolean;
  fetch(query: AdapterQuery, signal?: AbortSignal): Promise<AdapterFinding<TData>>;
}
