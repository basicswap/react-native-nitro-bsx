import type { TurboModule } from "react-native";
import { TurboModuleRegistry } from "react-native";
import type { EventEmitter } from "react-native/Libraries/Types/CodegenTypes";

export type RPCPair = {
  reqid: string;
  method: string;
  data: string;
};

export interface Spec extends TurboModule {
  setItem(value: string, key: string): void;
  getItem(key: string): string | null;
  removeItem(key: string): void;
  clear(): void;
  startServer(port: number): void;
  stopServer(): void;
  readonly onRpcData: EventEmitter<RPCPair>;
  resolveRpc(requestId: string, response: string): void;
}

export default TurboModuleRegistry.getEnforcing<Spec>("NativeLocalStorage");
