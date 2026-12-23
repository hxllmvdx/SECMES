import {
  useEffect,
  useRef,
  useState,
  type CSSProperties,
  type FormEvent,
} from "react";
import {
  MessagesSquare,
  UsersRound,
  UserPlus,
  SquarePen,
  Ellipsis,
  ShieldCheck,
  X,
  LogOut,
  MessageCirclePlus,
} from "lucide-react";
import {
  login,
  request,
  type Contact,
  type State,
  type User,
  type Room,
  type Update,
  type Item,
  type Transfer,
} from "./client";
import { labels, options, type Suite } from "./crypto";
import { Conversation, clock } from "./Conversation";
import vista from "./vista.svg";
import "./App.css";

const logo = (
  <svg className="logo" viewBox="0 0 36 40" aria-label="SECMES">
    <path
      d="M18 1 34 7v12c0 9-7 15-16 20C9 34 2 28 2 19V7Z"
      fill="currentColor"
    />
    <path
      d="M25 12H14a4 4 0 0 0 0 8h8a4 4 0 0 1 0 8H11"
      stroke="#382066"
      strokeWidth="4"
      strokeLinecap="round"
      fill="none"
    />
  </svg>
);
function Face({
  user,
  size = 42,
  online = false,
}: {
  user: User;
  size?: number;
  online?: boolean;
}) {
  return (
    <span
      aria-hidden
      className="initials"
      style={{ "--s": size + "px" } as CSSProperties}
    >
      {user.name
        .split(/\s+/)
        .slice(0, 2)
        .map((p) => Array.from(p)[0])
        .join("")
        .toUpperCase()}
      {online && <i className="online" />}
    </span>
  );
}
function Person({ user }: { user: User }) {
  return (
    <div className="row">
      <Face user={user} size={48} />
      <div className="grow">
        <h3>{user.name}</h3>
        <span className="sub">@{user.login}</span>
      </div>
    </div>
  );
}
function Auth({
  enter,
}: {
  enter: (u: string, p: string, n: string | null) => Promise<void>;
}) {
  const [reg, setReg] = useState(true),
    [busy, setBusy] = useState(false),
    [error, setError] = useState("");
  async function submit(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    const f = new FormData(e.currentTarget),
      get = (k: string) => String(f.get(k) || "");
    if (reg && !get("name").trim()) return setError("Укажите отображаемое имя");
    if (!/^[\p{L}\p{N}._-]{3,48}$/u.test(get("login").trim()))
      return setError(
        "Логин от 3 символов. Используйте буквы, цифры, точку, дефис или подчёркивание.",
      );
    if (reg && get("password") !== get("repeat"))
      return setError("Пароли не совпадают");
    setBusy(true);
    setError("");
    try {
      await enter(
        get("login").trim(),
        get("password"),
        reg ? get("name").trim() : null,
      );
    } catch (e) {
      setError(String(e));
    } finally {
      setBusy(false);
    }
  }
  return (
    <div className="gate">
      <div className="night">
        <div className="word">{logo}SECMES</div>
        <h2>
          Личное остаётся
          <br />
          личным.
        </h2>
        <img className="vista" alt="" src={vista} />
      </div>
      <form className="authpanel" onSubmit={submit}>
        <h2>{reg ? "Создать аккаунт" : "Войти в SECMES"}</h2>
        {reg && (
          <label>
            Отображаемое имя
            <input
              required
              name="name"
              maxLength={48}
              autoComplete="name"
              placeholder="Как вас будут видеть другие"
            />
          </label>
        )}
        <label>
          Логин
          <input
            required
            name="login"
            autoCorrect="off"
            spellCheck={false}
            maxLength={48}
            autoCapitalize="off"
            autoComplete="username"
            placeholder="Ваш логин"
          />
        </label>
        <label>
          Пароль
          <input
            required
            type="password"
            name="password"
            minLength={8}
            maxLength={128}
            placeholder="Не менее 8 символов"
            autoComplete={reg ? "new-password" : "current-password"}
          />
        </label>
        {reg && (
          <label>
            Повторите пароль
            <input
              required
              type="password"
              name="repeat"
              autoComplete="new-password"
              placeholder="Ещё раз"
            />
          </label>
        )}
        <span id="sm-err" role="alert">
          {error}
        </span>
        <button className="action primary" disabled={busy}>
          {busy ? "Подключение…" : reg ? "Зарегистрироваться" : "Войти"}
        </button>
        <div className="switch">
          {reg ? "Уже есть аккаунт?" : "Нет аккаунта?"}
          <button
            type="button"
            disabled={busy}
            onClick={() => {
              setReg(!reg);
              setError("");
            }}
          >
            {reg ? "Войти" : "Зарегистрироваться"}
          </button>
        </div>
      </form>
    </div>
  );
}

const titles = {
  profile: "Профиль",
  person: "Контакт",
  chatperson: "Контакт",
  remove: "Удалить контакт?",
  add: "Добавить контакт",
  create: "Новый секретный чат",
  more: "Управление чатом",
  info: "Защита и ключи",
  end: "Закрыть секретный чат?",
};
type Dialog = keyof typeof titles;
export default function App() {
  const [state, setState] = useState<State>(),
    [offline, setOffline] = useState(false),
    [contacts, setContacts] = useState(false);
  const [current, setCurrent] = useState(""),
    [person, setPerson] = useState(""),
    [modal, setModal] = useState<Dialog>();
  const [items, setItems] = useState<Record<string, Item[]>>({}),
    [unread, setUnread] = useState<Record<string, number>>({});
  const [jobs, setJobs] = useState<Record<string, Transfer>>({}),
    [toast, setToast] = useState(""),
    [busy, setBusy] = useState(false);
  const selected = useRef(""),
    generation = useRef(0),
    loaded = useRef(new Set<string>());
  const close = () => setModal(undefined);
  const warn = (e: unknown) => setToast(String(e));
  useEffect(() => {
    if (toast) {
      const t = setTimeout(() => setToast(""), 4500);
      return () => clearTimeout(t);
    }
  }, [toast]);
  useEffect(() => {
    const key = (e: KeyboardEvent) => {
      if (e.key === "Escape") close();
    };
    window.addEventListener("keydown", key);
    return () => window.removeEventListener("keydown", key);
  }, []);
  function reset() {
    generation.current++;
    loaded.current.clear();
    selected.current = "";
    setState(undefined);
    setCurrent("");
    setPerson("");
    setItems({});
    setUnread({});
    setJobs({});
    setContacts(false);
    setOffline(false);
    close();
  }
  async function history(id: string, before = "") {
    const session = generation.current;
    try {
      const page = await request<Item[]>({ op: "history", id, before });
      if (session !== generation.current) return false;
      setItems((prev) => {
        const messages = new Map(page.map((m) => [m.id, m]));
        for (const m of prev[id] || []) messages.set(m.id, m);
        return { ...prev, [id]: Array.from(messages.values()) };
      });
      return page.length === 60;
    } catch (e) {
      loaded.current.delete(id);
      warn(e);
      return false;
    }
  }
  function update(e: Update) {
    switch (e.type) {
      case "state":
        setState(e);
        setOffline(false);
        for (const r of e.rooms)
          if (!loaded.current.has(r.id)) {
            loaded.current.add(r.id);
            void history(r.id);
          }
        break;
      case "offline":
        setOffline(true);
        break;
      case "ended":
        reset();
        warn(e.message);
        break;
      case "error":
        warn(e.message);
        break;
      case "progress":
        setJobs((j) => ({ ...j, [e.id]: e }));
        break;
      case "stop":
        setJobs((j) => {
          const copy = { ...j };
          delete copy[e.id];
          return copy;
        });
        break;
      case "item":
        setItems((prev) => {
          const list = prev[e.room] || [];
          return {
            ...prev,
            [e.room]: list.some((m) => m.id === e.item.id)
              ? list.map((m) => (m.id === e.item.id ? e.item : m))
              : [...list, e.item],
          };
        });
        if (!e.item.mine && selected.current !== e.room)
          setUnread((u) => ({ ...u, [e.room]: (u[e.room] || 0) + 1 }));
    }
  }
  async function enter(u: string, p: string, n: string | null) {
    const session = ++generation.current;
    await login(u, p, n, (e) => {
      if (session === generation.current) update(e);
    });
  }
  function open(id: string) {
    selected.current = id;
    setCurrent(id);
    setUnread((u) => ({ ...u, [id]: 0 }));
    setContacts(false);
    close();
  }
  function dialog(d: Dialog, id = "") {
    setPerson(id);
    setModal(d);
  }
  async function run(f: () => Promise<unknown>) {
    if (busy) return;
    setBusy(true);
    try {
      await f();
      close();
    } catch (e) {
      warn(e);
    } finally {
      setBusy(false);
    }
  }
  const notice = toast && (
    <div role="status" className="toast">
      {toast}
    </div>
  );
  if (!state)
    return (
      <main id="secmes">
        <Auth enter={enter} />
        {notice}
      </main>
    );
  const { me, rooms } = state,
    people = state.contacts;
  const roomFor = (id: string) => rooms.find((r) => r.peer === id);
  const room = rooms.find((r) => r.id === current);
  const peer = people.find((c) => c.peer.id === room?.peer)?.peer;
  const contact = people.find((c) => c.peer.id === person),
    q = contact?.peer,
    existing = roomFor(person);
  const friends = people.filter((c) => c.status === "accepted");
  const available = friends.filter((c) => !roomFor(c.peer.id));
  const latest = (r?: Room) => (r ? items[r.id]?.slice(-1)[0] : undefined);
  function group(label: string, list: Contact[]) {
    if (!list.length) return null;
    return (
      <>
        <div className="eyebrow">
          {label} · {list.length}
        </div>
        {list.map(({ peer: p }) => {
          const r = roomFor(p.id),
            last = latest(r);
          return (
            <button
              key={p.id}
              className={
                "person row " + (!contacts && r?.id === current ? "picked" : "")
              }
              onClick={() =>
                contacts ? dialog("person", p.id) : r && open(r.id)
              }
            >
              <Face user={p} online={r?.online && !offline} />
              <span className="grow">
                <span className="row">
                  <b className="ell grow">{p.name}</b>
                  {!contacts && last && <small>{clock(last.time)}</small>}
                </span>
                <span className="row snippet">
                  <span className="ell grow">
                    {contacts
                      ? "@" + p.login
                      : last?.name || last?.text || "Новый чат"}
                  </span>
                  {!contacts && r && !!unread[r.id] && (
                    <span className="count">{unread[r.id]}</span>
                  )}
                </span>
              </span>
            </button>
          );
        })}
      </>
    );
  }
  const chats = friends
    .filter((c) => roomFor(c.peer.id))
    .sort(
      (a, b) =>
        (latest(roomFor(b.peer.id))?.time || 0) -
        (latest(roomFor(a.peer.id))?.time || 0),
    );
  const act = (label: string, f: () => void, style = "soft") => (
    <button
      type="button"
      disabled={busy}
      className={"action " + style}
      onClick={f}
    >
      {label}
    </button>
  );
  const change = (op: "join" | "leave" | "close" | "remove", id: string) =>
    run(() => request({ op, id }));
  const modalContent = () => {
    switch (modal) {
      case "profile":
        return (
          <>
            <div className="account">
              <Face user={me} size={74} />
              <h3>{me.name}</h3>
              <span className="sub">@{me.login}</span>
            </div>
            <button
              className="action danger"
              onClick={() =>
                run(async () => {
                  try {
                    await request({ op: "logout" });
                  } finally {
                    reset();
                  }
                })
              }
            >
              <LogOut size={18} />
              Выйти
            </button>
          </>
        );
      case "add":
        return (
          <form
            onSubmit={(e) => {
              e.preventDefault();
              const login = String(new FormData(e.currentTarget).get("login"))
                .trim()
                .replace(/^@/, "");
              void run(async () => {
                const user = await request<User>({ op: "find", login });
                if (user.id === me.id) throw Error("Это ваш логин");
                if (people.some((c) => c.peer.id === user.id))
                  throw Error("Контакт или заявка уже есть");
                await request({ op: "request", id: user.id });
                setContacts(true);
                warn("Заявка отправлена");
              });
            }}
          >
            <label>
              Логин
              <input
                required
                autoFocus
                name="login"
                autoCorrect="off"
                spellCheck={false}
                placeholder="@username"
                maxLength={49}
              />
            </label>
            <p className="sub">
              После принятия заявки можно будет создать чат.
            </p>
            <button disabled={busy} className="action primary">
              Отправить заявку
            </button>
          </form>
        );
      case "person":
      case "chatperson":
        if (!q || !contact) return null;
        return (
          <>
            <Person user={q} />
            {contact.status === "accepted" ? (
              <>
                {modal === "person" &&
                  act(
                    existing ? "Открыть чат" : "Начать секретный чат",
                    () =>
                      existing ? open(existing.id) : dialog("create", person),
                    "primary",
                  )}
                {act(
                  "Удалить контакт",
                  () => dialog("remove", person),
                  "danger",
                )}
              </>
            ) : contact.incoming ? (
              [true, false].map((accept) => (
                <button
                  key={String(accept)}
                  disabled={busy}
                  className={"action " + (accept ? "primary" : "soft")}
                  onClick={() =>
                    run(() => request({ op: "respond", id: person, accept }))
                  }
                >
                  {accept ? "Принять заявку" : "Отклонить"}
                </button>
              ))
            ) : (
              act("Отозвать заявку", () => change("remove", person))
            )}
          </>
        );
      case "remove":
        return (
          q && (
            <>
              <Person user={q} />
              <p>Активный чат будет закрыт для обоих участников.</p>
              {act("Удалить", () => change("remove", person), "danger")}
              {act("Отмена", close)}
            </>
          )
        );
      case "create":
        return available.length ? (
          <form
            onSubmit={(e) => {
              e.preventDefault();
              const data = new FormData(e.currentTarget);
              const suite = labels.map((k) => Number(data.get(k))) as Suite;
              void run(async () =>
                open(
                  await request<string>({
                    op: "create",
                    id: String(data.get("peer")),
                    suite,
                  }),
                ),
              );
            }}
          >
            <label>
              Собеседник
              <select name="peer" defaultValue={person || available[0].peer.id}>
                {available.map(({ peer: p }) => (
                  <option key={p.id} value={p.id}>
                    {p.name} · @{p.login}
                  </option>
                ))}
              </select>
            </label>
            {options.map((list, i) => (
              <label key={i}>
                {labels[i]}
                <select name={labels[i]} defaultValue={[2, 6, 2][i]}>
                  {list.map((v, j) => (
                    <option key={v} value={j + 1}>
                      {v}
                    </option>
                  ))}
                </select>
              </label>
            ))}
            <button className="action primary" disabled={busy}>
              Создать чат
            </button>
          </form>
        ) : (
          <>
            <p>
              {friends.length
                ? "Со всеми контактами уже есть чаты."
                : "Добавьте контакт, чтобы начать общение."}
            </p>
            {act("Добавить контакт", () => dialog("add"), "primary")}
          </>
        );
      case "more":
        return (
          room &&
          peer && (
            <>
              <Person user={peer} />
              <button className="action soft" onClick={() => dialog("info")}>
                <ShieldCheck size={18} />
                Защита и ключи
              </button>
              {room.joined ? (
                <>
                  {act("Отключиться", () => change("leave", room.id))}
                  {room.owner &&
                    [peer.id, ""].map((target) => (
                      <button
                        className="action soft"
                        key={target}
                        onClick={() =>
                          run(() =>
                            request({ op: "disconnect", id: room.id, target }),
                          )
                        }
                      >
                        {target ? "Отключить собеседника" : "Отключить обоих"}
                      </button>
                    ))}
                </>
              ) : (
                act("Подключиться", () => change("join", room.id), "primary")
              )}
              <div className="spl" />
              {act("Закрыть чат навсегда", () => dialog("end"), "danger")}
            </>
          )
        );
      case "end":
        return (
          room && (
            <>
              <p>
                Оба участника будут отключены. Чтобы продолжить общение,
                понадобится новый чат.
              </p>
              {act("Закрыть чат", () => change("close", room.id), "danger")}
              {act("Отмена", close)}
            </>
          )
        );
      case "info":
        return (
          room && (
            <>
              <div className="detail">
                {room.suite.map((v, i) => (
                  <div className="row" key={i}>
                    <span>{labels[i]}</span>
                    <b>{options[i][v - 1]}</b>
                  </div>
                ))}
                <div className="row">
                  <span>Обмен ключами</span>
                  <b>X3DH · Double Ratchet</b>
                </div>
              </div>
              {room.fingerprint ? (
                <>
                  <p>
                    Сравните этот код с собеседником при встрече или по звонку.
                  </p>
                  <div className="detail mono">
                    {room.fingerprint.match(/.{4}/g)?.join(" ")}
                  </div>
                  {room.verified ? (
                    <p className="green">Вы подтвердили совпадение кодов</p>
                  ) : (
                    act(
                      "Коды совпадают",
                      () => run(() => request({ op: "verify", id: room.id })),
                      "primary",
                    )
                  )}
                </>
              ) : (
                <p>Код появится после обмена ключами.</p>
              )}
              {act("Назад", () => dialog("more"))}
            </>
          )
        );
    }
  };
  const content = modalContent();
  return (
    <main id="secmes">
      <div className="shell" inert={!!content}>
        <nav className="rail">
          {logo}
          <button
            title="Чаты"
            className={contacts ? "" : "chosen"}
            onClick={() => setContacts(false)}
          >
            <MessagesSquare />
          </button>
          <button
            title="Контакты"
            className={contacts ? "chosen" : ""}
            onClick={() => setContacts(true)}
          >
            <UsersRound />
            {people.some((c) => c.incoming && c.status === "pending") && (
              <span className="mark" />
            )}
          </button>
          <div className="grow" />
          <button title="Профиль" onClick={() => dialog("profile")}>
            <Face user={me} size={37} />
          </button>
        </nav>
        <aside className="side">
          <div className="top row">
            <h2 className="grow">{contacts ? "Контакты" : "Чаты"}</h2>
            <button
              className="icon primary"
              title={contacts ? "Добавить контакт" : "Новый секретный чат"}
              onClick={() => dialog(contacts ? "add" : "create")}
            >
              {contacts ? <UserPlus /> : <SquarePen />}
            </button>
          </div>
          <div className="list">
            {contacts ? (
              <>
                {group(
                  "Заявки",
                  people.filter((c) => c.status === "pending" && c.incoming),
                )}
                {group("Мои контакты", friends)}
                {group(
                  "Отправленные",
                  people.filter((c) => c.status === "pending" && !c.incoming),
                )}
              </>
            ) : (
              <>
                {group(
                  "Активные",
                  chats.filter((c) => roomFor(c.peer.id)?.joined),
                )}
                {group(
                  "Отключены",
                  chats.filter((c) => !roomFor(c.peer.id)?.joined),
                )}
              </>
            )}
            {!(contacts ? people : chats).length && (
              <p className="empty sub">
                {contacts ? "Пока нет контактов" : "Пока нет чатов"}
              </p>
            )}
          </div>
          {offline && (
            <div className="sidefoot">Восстанавливаем соединение…</div>
          )}
        </aside>
        <section className="room">
          {room && peer ? (
            <>
              <header className="header row">
                <button
                  className="who row"
                  title={"Профиль · " + peer.name}
                  onClick={() => dialog("chatperson", peer.id)}
                >
                  <Face user={peer} online={room.online && !offline} />
                  <span className="grow">
                    <strong className="ell">{peer.name}</strong>
                    <span className="sub">
                      {offline
                        ? "Нет соединения"
                        : !room.joined
                          ? "Вы отключены"
                          : room.online
                            ? "В сети"
                            : "Собеседник не в сети"}
                    </span>
                  </span>
                </button>
                <div className="grow" />
                <button
                  title="Управление чатом"
                  className="icon"
                  onClick={() => dialog("more")}
                >
                  <Ellipsis />
                </button>
              </header>
              <Conversation
                key={room.id}
                room={room}
                offline={offline}
                items={items[room.id] || []}
                jobs={Object.values(jobs).filter((j) => j.room === room.id)}
                warn={warn}
                history={history}
              />
            </>
          ) : (
            <div className="empty">
              <MessageCirclePlus size={38} />
              <h3>{chats.length ? "Выберите чат" : "Начните общение"}</h3>
              <p className="sub">
                {chats.length
                  ? "Откройте переписку из списка слева."
                  : friends.length
                    ? "Создайте секретный чат с контактом."
                    : "Найдите собеседника по логину и отправьте заявку."}
              </p>
              {!chats.length &&
                act(
                  friends.length ? "Новый секретный чат" : "Добавить контакт",
                  () => dialog(friends.length ? "create" : "add"),
                  "primary",
                )}
            </div>
          )}
        </section>
      </div>
      {modal && content && (
        <div
          className="layer"
          onMouseDown={(e) => {
            if (e.target === e.currentTarget) close();
          }}
        >
          <section
            className="box"
            role="dialog"
            aria-modal
            aria-label={titles[modal]}
          >
            <header className="row">
              <h2 className="grow">{titles[modal]}</h2>
              <button
                className="icon"
                autoFocus
                aria-label="Закрыть"
                onClick={close}
              >
                <X />
              </button>
            </header>
            {content}
          </section>
        </div>
      )}
      {notice}
    </main>
  );
}
