export declare const LOG_ID = "crawlcheck-resolve-log-v1";
export declare const GITHUB_OIDC_ISSUER = "https://token.actions.githubusercontent.com";
/** The witness token issuer (same value as GITHUB_OIDC_ISSUER, which stays exported). */
export declare const WITNESS_TOKEN_ISSUER = "https://token.actions.githubusercontent.com";
export declare const WITNESS_KEY: Readonly<{
    key_id: "37167de23f41edb1";
    public_key: "Ru4b6LqB-UFdr0KPLpSGpLluX0x3ifLyjhw46fjeIA8";
}>;
export declare const WITNESS_COSIG_VERSION = "crawlcheck-log-witness/v1";
export declare function witnessMessage(batch: any, sthSha256: any, time: any): string;
/** A new, empty store. It is plain JSON: keep it across runs (a file, any key-value store) so later heads are checked against earlier ones. */
export declare function newLogStore(): {
    v: number;
    log_id: string;
    heads: {};
    forks: never[];
    witnessed: null;
};
/**
 * Check one signed tree head (kind crawlcheck-log-sth) against everything the store already holds, then keep it.
 * Returns { state: "new" | "known" | "fork" | "invalid", why?, fork? }. invalid means the document is not a head
 * CrawlCheck signed (it proves nothing either way, and it is not kept); fork means two signed heads that contradict
 * each other.
 * opts.publishedKids: key ids from the published directory; a head signed by another key is invalid.
 * opts.keyPolicy: keyPolicyFrom(directory, rotation) / publishedKeyPolicy(); the head must also be signed by a key the
 *   signing policy allows for log heads at its time. Pass one of the two: without either, the head is checked against
 *   its own key only, anyone can make one, and it is kept marked issuer_checked: false. Such a head never forms a fork
 *   with a checked head (the checked one replaces it), and a fork between two of them says so in its proof text.
 */
export declare function logObserve(store: any, sth: any, opts?: {}): Promise<{
    state: string;
    fork: {
        kind: any;
        batch: any;
        why: any;
        a: any;
        b: any;
        detected_at: string;
        issuer_checked: boolean;
        proof: string;
    };
} | {
    state: string;
    why: string;
} | {
    why?: undefined;
    state: string;
}>;
/**
 * Re-check what a store holds against CrawlCheck's keys (opts.publishedKids or opts.keyPolicy, one is required): a
 * fork that carries its two heads is kept only when both are signed by a published key, and a head only when it is. Use it on a
 * store saved by an earlier release, or after heads were observed without a key list.
 * Returns { forks_dropped, heads_dropped }.
 */
export declare function logPrune(store: any, opts?: {}): Promise<{
    forks_dropped: number;
    heads_dropped: number;
}>;
/** Observe the head inside a Resolve answer (transparency.sth), if it has one. */
export declare function logObserveAnswer(store: any, answer: any, opts?: {}): Promise<{
    state: string;
    fork: {
        kind: any;
        batch: any;
        why: any;
        a: any;
        b: any;
        detected_at: string;
        issuer_checked: boolean;
        proof: string;
    };
} | {
    state: string;
    why: string;
} | {
    why?: undefined;
    state: string;
} | {
    state: string;
}>;
/** The signed heads this store holds, newest first: what a client sends its peers. */
export declare function logHeads(store: any, limit?: number): any[];
/** Gossip: check heads another client holds against this store. Returns { forks, results }. */
export declare function logGossip(store: any, sths: any, opts?: {}): Promise<{
    forks: any;
    results: (({
        batch: any;
        sha256: any;
    } & {
        state: string;
        fork: {
            kind: any;
            batch: any;
            why: any;
            a: any;
            b: any;
            detected_at: string;
            issuer_checked: boolean;
            proof: string;
        };
    }) | ({
        batch: any;
        sha256: any;
    } & {
        state: string;
        why: string;
    }) | ({
        batch: any;
        sha256: any;
    } & {
        why?: undefined;
        state: string;
    }))[];
}>;
/**
 * Verify a witness co-signature: the JWT's RS256 signature against GitHub's published keys (jwks: the JSON from
 * https://token.actions.githubusercontent.com/.well-known/jwks), its issuer, repository, workflow and audience
 * crawlcheck-sth:<sthSha256>. exp is not checked: the token is a record of what the witness saw when it ran.
 * Returns { ok: true | false | null, why, claims? }; null when GitHub no longer publishes the key that signed it.
 */
export declare function verifyWitnessToken(token: any, sthSha256: any, jwks: any): Promise<{
    ok: boolean;
    why: string;
    claims?: undefined;
} | {
    ok: null;
    why: string;
    claims: any;
} | {
    ok: boolean;
    why: string;
    claims: any;
}>;
/**
 * 1.19.0: verify the witness job's own-key co-signature (record.cosig) over a head. opts.key overrides the pinned key
 * (tests); opts.published is the document from /api/v1/log/witness/key, compared with the pinned key when given.
 * Returns { ok: true | false | null, why }: null when the record has no co-signature or no key is pinned in this build.
 */
export declare function verifyWitnessCosig(cosig: any, batch: any, sthSha256: any, opts?: {}): Promise<{
    ok: null;
    why: string;
} | {
    ok: boolean;
    why: string;
}>;
/**
 * Online check of a store against the log and its outside witness. get(path) must return parsed JSON from
 * https://crawlcheck.io (the SDK clients pass their own). Steps: observe the current head; fetch the last witnessed
 * head and verify the witness job's co-signature; walk the chain from the witnessed head down to the oldest head this store
 * holds (at most opts.maxWalk batches), observing every link, so any head this client was shown that the witness's
 * chain does not contain surfaces as a fork. Heads newer than the witnessed one are listed as unwitnessed.
 */
export declare function walkHeads(get: any, hi: any, lo: any): Promise<any[]>;
export declare function logCheck(store: any, get: any, opts?: {}): Promise<{
    consistent: boolean;
    forks: any;
    all_forks: any;
    witnessed: {
        batch: any;
        sha256: any;
        at: any;
        run_id: any;
        token: boolean | null;
        cosig: boolean | null;
        ok: boolean | null;
        why: string;
        observed: string;
    } | null;
    unwitnessed: {
        batch: number;
        sha256: any;
        created_at: any;
    }[];
    stale_unwitnessed: {
        batch: number;
        sha256: any;
        created_at: any;
    }[];
    summary: string;
}>;
/**
 * 1.17.0: whether a second-observer reading's key was bound to a signed run identity. Reads checks.observer_identity, the
 * current name, and falls back to checks.github_identity, the deprecated name (served until 2027-06-16). null when neither is present.
 */
export declare function observerIdentity(checks: any): any;
