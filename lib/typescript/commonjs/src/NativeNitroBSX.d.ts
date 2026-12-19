import type { NotificationPair, SignTxResult } from "./specs/NitroBSX.nitro";
export type { NotificationPair, SignOutcome, SignTxResult, } from "./specs/NitroBSX.nitro";
type Listener<T> = (payload: T) => void;
export type Subscription = {
    remove: () => void;
};
declare const _default: {
    onMessage: (listener: Listener<NotificationPair>) => Subscription;
    onSettingsChanged: (listener: Listener<NotificationPair>) => Subscription;
    onBridgeState: (listener: Listener<boolean>) => Subscription;
    onStartup: (listener: Listener<string>) => Subscription;
    getVersionString: () => string;
    getSqliteVersion: () => string;
    getCompiledCoins: () => string[];
    setGetKey: (callback: (key_id: string, coin: string) => string) => void;
    setSignTx: (callback: (psbt_hex: string, coin: string) => Promise<SignTxResult>) => void;
    setGetBalance: (callback: (coin: string) => Promise<bigint>) => void;
    getPubkey: (vk: string) => string;
    getPubkeyID: (pk: string) => string;
    getKeyID: (vk: string) => string;
    setDataDir: (datadir_path: string) => number;
    setAppType: (app_type: number) => number;
    setMainExtkey: (extkey_hex: string) => number;
    setMainKeyPassword: (password: string) => number;
    setRestoreMnemonic: (mnemonic: string, birthday: string, passphrase?: string, store_passphrase?: boolean) => number;
    setRestoreRefundAddress: (coin: string, address: string) => number;
    setRestoreBirthday: (birthday: string) => number;
    setSkipRecovery: () => number;
    getMnemonic: (password: string) => import("react-native-nitro-modules").AnyMap;
    changeMainKeyPassword: (old_password: string, password: string) => import("react-native-nitro-modules").AnyMap;
    getRandomBytes: (num_bytes: number) => string;
    parseAmount: (coin: string, amount: string) => import("react-native-nitro-modules").Int64;
    validateAddress: (coin: string, address: string) => boolean;
    addressError: (coin: string, address: string) => string;
    startDebugRpc: (port: number) => number;
    initialise: () => Promise<number>;
    stop: () => number;
    isRunning: () => boolean;
    getInfo: () => import("react-native-nitro-modules").AnyMap;
    getMemStats: () => import("react-native-nitro-modules").AnyMap;
    getCoinPrices: () => import("react-native-nitro-modules").AnyMap;
    getRequestInfo: (request_id_hex: string) => import("react-native-nitro-modules").AnyMap;
    getSwapInfo: (swap_id_hex: string) => import("react-native-nitro-modules").AnyMap;
    listSwaps: () => import("react-native-nitro-modules").AnyMap;
    listRequests: () => import("react-native-nitro-modules").AnyMap;
    getSettings: () => import("react-native-nitro-modules").AnyMap;
    setSettings: (data: any) => import("react-native-nitro-modules").AnyMap;
    setDebugFlag: (data: any) => import("react-native-nitro-modules").AnyMap;
    /**
     * Whether the database holds an unfinished swap. Answerable with only
     * setDataDir() called, so a host can decide whether to start the core.
     */
    hasActiveSwaps: () => import("react-native-nitro-modules").AnyMap;
    /** The outputs lock tx a will carry, as {address, value}, for the host to fund. */
    getSwapFundingOutputs: (coin: string, coinTo: string, amount: string) => import("react-native-nitro-modules").AnyMap;
    recordWalletLock: (request_id_hex: string, coin: string, txid_hex: string, vout: number, handle_hex: string, value: bigint) => import("react-native-nitro-modules").AnyMap;
    listWalletLocks: (unreleased_only: boolean) => import("react-native-nitro-modules").AnyMap;
    markWalletLockReleased: (request_id_hex: string, coin: string, txid_hex: string, vout: number) => import("react-native-nitro-modules").AnyMap;
    /**
     * Purges a swap, or a request and every swap under it, from the database.
     * Refused while the swap has not ended.
     */
    removeSwap: (swap_id_hex: string) => import("react-native-nitro-modules").AnyMap;
    removeRequest: (request_id_hex: string) => import("react-native-nitro-modules").AnyMap;
    abandonSwap: (swap_id_hex: string) => import("react-native-nitro-modules").AnyMap;
    revokeOpenRequests: () => import("react-native-nitro-modules").AnyMap;
    addCaCert: (label: string, host: string, port: number, pem: string) => import("react-native-nitro-modules").AnyMap;
    listCaCerts: () => import("react-native-nitro-modules").AnyMap;
    removeCaCert: (id: bigint) => import("react-native-nitro-modules").AnyMap;
    listPinnedCerts: () => import("react-native-nitro-modules").AnyMap;
    removePinnedCert: (host: string, port: number) => import("react-native-nitro-modules").AnyMap;
    savedAddresses: (coin: string) => import("react-native-nitro-modules").AnyMap;
    rememberAddress: (coin: string, address: string, label?: string) => import("react-native-nitro-modules").AnyMap;
    forgetAddress: (coin: string, address: string) => import("react-native-nitro-modules").AnyMap;
    createDeposit: (data: any) => import("react-native-nitro-modules").AnyMap;
    listDeposits: () => import("react-native-nitro-modules").AnyMap;
    requestOffersEstimate: (data: any) => import("react-native-nitro-modules").AnyMap;
    getOffersEstimate: (message_id_hex: string) => import("react-native-nitro-modules").AnyMap;
    requestDepositAgain: (deposit_id_hex: string, min_amount_to: bigint, coin_to?: string, address_to?: string) => import("react-native-nitro-modules").AnyMap;
    cancelDeposit: (deposit_id_hex: string) => import("react-native-nitro-modules").AnyMap;
    setDepositRefundAddress: (deposit_id_hex: string, address: string) => import("react-native-nitro-modules").AnyMap;
    rescueDeposit: (deposit_id_hex: string) => import("react-native-nitro-modules").AnyMap;
    rescanDeposits: (coin: string, from_date?: string, from_height?: number) => import("react-native-nitro-modules").AnyMap;
    stopDepositScan: (coin: string) => import("react-native-nitro-modules").AnyMap;
    requestSwapRecovery: () => import("react-native-nitro-modules").AnyMap;
    clearFailedBlocks: (coin: string) => import("react-native-nitro-modules").AnyMap;
    /**
     * Regtest only. Clears all swap and chain data, leaving the settings intact,
     * so a new test can run against a new chain.
     */
    resetState: () => import("react-native-nitro-modules").AnyMap;
    requestSwap: (data: any) => Promise<import("react-native-nitro-modules").AnyMap>;
    acceptOffer: (offer_id_hex: string) => Promise<import("react-native-nitro-modules").AnyMap>;
};
export default _default;
//# sourceMappingURL=NativeNitroBSX.d.ts.map