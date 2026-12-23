import { Channel, invoke } from "@tauri-apps/api/core";
import type { Suite } from "./crypto";
export type User = { id: string; name: string; login: string };
export type Contact = {
  peer: User;
  status: "pending" | "accepted";
  incoming: boolean;
};
export type Room = {
  id: string;
  owner: boolean;
  peer: string;
  suite: Suite;
  online: boolean;
  joined: boolean;
  active: boolean;
  fingerprint?: string;
  verified: boolean;
};
export type State = {
  type: "state";
  me: User;
  contacts: Contact[];
  rooms: Room[];
};
export type Item = {
  id: string;
  mine: boolean;
  text: string;
  name: string;
  size: number;
  time: number;
  status: "sending" | "delivered" | "failed" | "received";
};
export type Transfer = {
  type: "progress";
  id: string;
  room: string;
  mine: boolean;
  name: string;
  size: number;
  done: number;
};
export type Update =
  | State
  | Transfer
  | { type: "stop"; id: string }
  | { type: "item"; room: string; item: Item }
  | { type: "error" | "ended"; message: string }
  | { type: "offline" };
type Command =
  | { op: "logout" }
  | { op: "find"; login: string }
  | { op: "create"; id: string; suite: Suite }
  | { op: "text"; id: string; text: string }
  | { op: "history"; id: string; before: string }
  | { op: "preview"; room: string; id: string }
  | { op: "respond"; id: string; accept: boolean }
  | { op: "disconnect"; id: string; target: string }
  | {
      op:
        "verify" | "join" | "leave" | "remove" | "request" | "cancel" | "close";
      id: string;
    };
export const request = <T = void>(command: Command) =>
  invoke<T>("request", { command });
export const attach = (room: string) => invoke("attach", { room });
export const save = (room: string, { id, name }: Item) =>
  invoke("save", { room, id, name });
export async function login(
  login: string,
  password: string,
  name: string | null,
  update: (event: Update) => void,
) {
  const events = new Channel<Update>();
  events.onmessage = update;
  await invoke("login", { login, password, name, events });
}
