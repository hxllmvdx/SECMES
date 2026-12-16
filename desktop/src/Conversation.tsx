import { useEffect, useLayoutEffect, useRef, useState, Fragment } from "react";
import {
  Paperclip,
  SendHorizontal,
  CheckCheck,
  Clock3,
  Download,
  FileText,
  X,
} from "lucide-react";
import {
  request,
  attach,
  save,
  type Item,
  type Room,
  type Transfer,
} from "./client";

export const clock = (time: number) =>
  new Date(time).toLocaleTimeString("ru", {
    hour: "2-digit",
    minute: "2-digit",
  });
const day = (time: number) =>
  new Date(time).toLocaleDateString("ru", {
    day: "numeric",
    month: "long",
    year: "numeric",
  });
const bytes = (n: number) =>
  n < 1024
    ? n + " Б"
    : n < 1048576
      ? (n / 1024).toFixed(1) + " КБ"
      : (n / 1048576).toFixed(1) + " МБ";

function Attachment({
  room,
  item,
  warn,
}: {
  room: string;
  item: Item;
  warn: (e: unknown) => void;
}) {
  const [src, setSrc] = useState<string | null>(null);
  useEffect(() => {
    let live = true;
    if (/\.(png|jpe?g|gif|webp)$/i.test(item.name)) {
      request<string | null>({ op: "preview", room, id: item.id })
        .then((url) => {
          if (live) setSrc(url);
        })
        .catch(warn);
    }
    return () => {
      live = false;
    };
  }, [room, item.id, item.name]);
  return (
    <button
      className="attachment"
      title="Сохранить как…"
      onClick={() => save(room, item).catch(warn)}
    >
      {src && <img src={src} alt={item.name} onError={() => setSrc(null)} />}
      <span className="doc row">
        {!src && <FileText />}
        <span className="grow">
          <b className="ell">{item.name}</b>
          <span className="sub">{bytes(item.size)}</span>
        </span>
        <Download size={18} />
      </span>
    </button>
  );
}
type Props = {
  room: Room;
  items: Item[];
  jobs: Transfer[];
  offline: boolean;
  warn: (e: unknown) => void;
  history: (id: string, before: string) => Promise<boolean>;
};
export function Conversation({
  room,
  items,
  jobs,
  offline,
  warn,
  history,
}: Props) {
  const [text, setText] = useState(""),
    [sending, setSending] = useState(false),
    [more, setMore] = useState(true);
  const feed = useRef<HTMLDivElement>(null);
  const id = room.id,
    last = items[items.length - 1];
  useLayoutEffect(() => {
    const el = feed.current;
    if (el) el.scrollTop = el.scrollHeight;
  }, [last?.id]);
  async function send() {
    if (!text.trim() || sending) return;
    setSending(true);
    try {
      await request({ op: "text", id, text });
      setText((value) => (value === text ? "" : value));
    } catch (e) {
      warn(e);
    } finally {
      setSending(false);
    }
  }
  return (
    <>
      <div className="chat" ref={feed}>
        {items.length >= 60 && more && (
          <button
            className="day"
            onClick={async () => {
              const el = feed.current;
              if (!el) return;
              const h = el.scrollHeight;
              setMore(await history(id, items[0].id));
              requestAnimationFrame(() => {
                el.scrollTop += el.scrollHeight - h;
              });
            }}
          >
            Ранние сообщения
          </button>
        )}
        {!items.length && (
          <p className="notice sub">
            {room.active
              ? "Сообщения и файлы защищены сквозным шифрованием."
              : "Обмен ключами начнётся, когда оба участника подключатся."}
          </p>
        )}
        {items.map((m, i) => (
          <Fragment key={m.id}>
            {(!i || day(m.time) !== day(items[i - 1].time)) && (
              <span className="day">{day(m.time)}</span>
            )}
            <div className={"msg " + (m.mine ? "mine" : "")}>
              {m.name ? (
                <Attachment room={id} item={m} warn={warn} />
              ) : (
                <span className="plain">{m.text}</span>
              )}
              <span className="time">
                {clock(m.time)}
                {m.mine &&
                  (m.status === "delivered" ? (
                    <CheckCheck aria-label="Доставлено" size={15} />
                  ) : m.status === "sending" ? (
                    <Clock3 aria-label="Отправка" size={13} />
                  ) : (
                    "Не доставлено"
                  ))}
              </span>
            </div>
          </Fragment>
        ))}
      </div>
      {jobs.map((j) => (
        <div key={j.id} className="transfer">
          <div className="row">
            <div className="grow">
              <b className="ell">{j.name}</b>
              <div className="sub">
                {j.mine ? "Шифрование и отправка" : "Получение и расшифровка"} ·{" "}
                {bytes(j.done)} / {bytes(j.size)}
              </div>
            </div>
            <button
              title="Отменить передачу"
              className="icon"
              onClick={() => request({ op: "cancel", id: j.id }).catch(warn)}
            >
              <X />
            </button>
          </div>
          <progress value={j.done} max={j.size || 1} aria-label={j.name} />
        </div>
      ))}
      {offline ? (
        <p className="composer center row">Восстанавливаем соединение…</p>
      ) : !room.joined ? (
        <div className="composer row center">
          <button
            className="action primary"
            onClick={() => request({ op: "join", id }).catch(warn)}
          >
            Подключиться к чату
          </button>
        </div>
      ) : !room.online || !room.active ? (
        <div className="composer row center sub">
          {room.online
            ? "Согласование ключей…"
            : "Ожидаем подключения собеседника"}
        </div>
      ) : (
        <form
          className="composer row"
          onSubmit={(e) => {
            e.preventDefault();
            void send();
          }}
        >
          <button
            type="button"
            className="icon"
            title="Прикрепить файл"
            onClick={() => attach(id).catch(warn)}
          >
            <Paperclip />
          </button>
          <input
            className="grow"
            autoFocus
            maxLength={8192}
            placeholder="Написать сообщение…"
            aria-label="Сообщение"
            value={text}
            onChange={(e) => setText(e.target.value)}
          />
          <button
            className="send"
            disabled={sending || !text.trim()}
            title="Отправить"
          >
            <SendHorizontal />
          </button>
        </form>
      )}
    </>
  );
}
