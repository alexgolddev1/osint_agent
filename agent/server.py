"""API в формате OpenAI для Open WebUI. Шаги агента идут как reasoning_content, отчёт как обычный ответ."""
import json, threading, time, urllib.request, uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from agent import agent

MODEL_ID = "osint-agent"
BUSY = threading.Lock()  # видеокарта одна, запросы идут по очереди

class Gone(Exception):
    """Пользователь закрыл чат или нажал «Стоп»."""

def plain(content):
    if isinstance(content, list):
        content = "\n".join(p.get("text", "") for p in content if isinstance(p, dict) and p.get("type") == "text")
    return content or ""

def split(messages):
    """Последний вопрос и короткая история: у модели небольшой контекст."""
    talk = [{"role": m["role"], "content": plain(m.get("content"))} for m in messages if m.get("role") in ("user", "assistant")]
    if not talk or talk[-1]["role"] != "user" or not talk[-1]["content"].strip():
        raise ValueError("нет вопроса пользователя")
    return talk[-1]["content"], [{**m, "content": m["content"][:1500]} for m in talk[:-1]][-4:]

def answer(question, history, step):
    while not BUSY.acquire(timeout=1):
        step("")
    try:
        if question.startswith("### Task:"):  # служебные запросы Open WebUI, например заголовок чата
            return agent.chat([{"role": "user", "content": question[:6000]}], tools=False)["content"]
        text, calls, path = agent.ask(question, history, step)
        return text + (f"\n\n---\n*Проверок: {len(calls)}. Файл на сервере: {path}*" if path else "")
    finally:
        BUSY.release()

class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def reply(self, code, data):
        body = json.dumps(data, ensure_ascii=False).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/health":
            self.reply(200, {"ok": True})
        elif self.path == "/v1/models":
            self.reply(200, {"object": "list", "data": [{"id": MODEL_ID, "object": "model", "created": 0, "owned_by": "local"}]})
        else:
            self.reply(404, {"error": {"message": "нет такого адреса"}})

    def do_POST(self):
        if self.path != "/v1/chat/completions":
            return self.reply(404, {"error": {"message": "нет такого адреса"}})
        try:
            body = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))))
            question, history = split(body["messages"])
        except (ValueError, KeyError, TypeError, AttributeError) as e:
            return self.reply(400, {"error": {"message": f"неверный запрос: {e}"}})
        base = {"id": "chatcmpl-" + uuid.uuid4().hex, "created": int(time.time()), "model": MODEL_ID}
        if body.get("stream"):
            return self.stream(base, question, history)
        try:
            text = answer(question, history, lambda s: None)
        except Exception as e:
            return self.reply(500, {"error": {"message": f"{type(e).__name__}: {e}"}})
        self.reply(200, {**base, "object": "chat.completion", "usage": {"prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0},
                         "choices": [{"index": 0, "finish_reason": "stop", "message": {"role": "assistant", "content": text}}]})

    def stream(self, base, question, history):
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream; charset=utf-8")
        self.send_header("Cache-Control", "no-cache")
        self.end_headers()
        lock, finished, gone = threading.Lock(), threading.Event(), threading.Event()

        def write(data):
            try:
                with lock:
                    self.wfile.write(data)
                    self.wfile.flush()
            except OSError:
                gone.set()
            if gone.is_set():
                raise Gone

        def send(delta, finish=None):
            chunk = {**base, "object": "chat.completion.chunk", "choices": [{"index": 0, "delta": delta, "finish_reason": finish}]}
            write(b"data: " + json.dumps(chunk, ensure_ascii=False).encode() + b"\n\n")

        def step(text):
            if gone.is_set():
                raise Gone
            if text:
                send({"reasoning_content": text + "\n\n"})

        def ping():  # держит соединение и замечает, что пользователь ушёл
            while not finished.wait(5):
                try:
                    write(b": ping\n\n")
                except Gone:
                    return

        threading.Thread(target=ping, daemon=True).start()
        try:
            send({"role": "assistant", "content": ""})
            if BUSY.locked():
                step("Жду, пока закончится предыдущий запрос")
            try:
                text = answer(question, history, step)
            except Gone:
                raise
            except Exception as e:
                text = f"Ошибка агента: {type(e).__name__}: {e}"
            send({"content": text})
            send({}, "stop")
            write(b"data: [DONE]\n\n")
        except Gone:
            pass
        finally:
            finished.set()

def serve(port=8000):
    server = ThreadingHTTPServer(("0.0.0.0", port), Handler)
    server.daemon_threads = True
    return server

def preload():
    """Загружает модель заранее, чтобы первый вопрос не ждал чтения с диска."""
    try:
        body = json.dumps({"model": agent.MODEL}).encode()
        urllib.request.urlopen(urllib.request.Request(agent.URL + "/api/generate", body), timeout=300).read()
        print("модель загружена")
    except OSError as e:
        print(f"модель не загружена заранее: {e}")

if __name__ == "__main__":
    threading.Thread(target=preload, daemon=True).start()
    serve().serve_forever()
