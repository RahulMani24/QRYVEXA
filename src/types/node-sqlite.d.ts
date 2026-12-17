declare module 'node:sqlite' {
  export interface SQLInputValue {}
  export type SupportedValueType = null | number | bigint | string | Uint8Array;

  export class StatementSync {
    all(...anonymousParameters: SupportedValueType[]): Record<string, unknown>[];
    get(...anonymousParameters: SupportedValueType[]): Record<string, unknown> | undefined;
    run(...anonymousParameters: SupportedValueType[]): {
      changes: number | bigint;
      lastInsertRowid: number | bigint;
    };
    setAllowBareNamedParameters(allow: boolean): void;
    setReadBigInts(readBigInts: boolean): void;
    sourceSQL: string;
    expandedSQL: string;
  }

  export class DatabaseSync {
    constructor(location: string, options?: { open?: boolean; readOnly?: boolean; enableForeignKeyConstraints?: boolean });
    close(): void;
    exec(sql: string): void;
    open(): void;
    prepare(sql: string): StatementSync;
  }
}
