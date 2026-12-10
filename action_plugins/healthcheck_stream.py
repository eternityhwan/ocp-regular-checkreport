"""Stream the local health check without command-module stdout buffering."""
import os
import selectors
import subprocess
import time

from ansible.plugins.action import ActionBase


class ActionModule(ActionBase):
    TRANSFERS_FILES = False

    def run(self, tmp=None, task_vars=None):
        result = super().run(tmp, task_vars)
        if self._task.check_mode:
            return dict(result, skipped=True, msg='Check mode')
        if self._connection.transport != 'local':
            return dict(result, failed=True, msg='healthcheck_stream requires the local bastion inventory')
        argv = self._task.args['argv']
        env = os.environ.copy()
        if env.get('TERM', 'dumb') != 'dumb' and os.isatty(1) and 'NO_COLOR' not in env:
            argv = [*argv, '--color=always']
        started = time.monotonic()
        last_progress = '[진행] Python 시작'
        pending = b''
        try:
            with subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                  stderr=subprocess.STDOUT, env=env) as process:
                try:
                    with selectors.DefaultSelector() as selector:
                        selector.register(process.stdout, selectors.EVENT_READ)
                        while selector.get_map():
                            ready = selector.select(5)
                            if not ready:
                                context = last_progress.rsplit(' · ', 1)[0]
                                self._display.display(f'{context} · {time.monotonic()-started:.1f}초 경과')
                                continue
                            chunk = os.read(process.stdout.fileno(), 65536)
                            if not chunk:
                                selector.unregister(process.stdout)
                                break
                            lines = (pending + chunk).split(b'\n')
                            pending = lines.pop()
                            for line in lines:
                                text = line.decode('utf-8', 'replace')
                                if text.startswith('[진행]'):
                                    last_progress = text
                                self._display.display(text)
                    if pending:
                        self._display.display(pending.decode('utf-8', 'replace'))
                    code = process.wait()
                finally:
                    if process.poll() is None:
                        process.kill()
        except OSError as exc:
            return dict(result, failed=True, msg=f'Health check execution failed ({type(exc).__name__})')
        return dict(result, changed=False, failed=code != 0, rc=code)
