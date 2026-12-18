# Copyright 2026 Visa, Inc.
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

"""The shipped tree-sitter rule set: every rule loads, compiles, cites a source and is exercised."""
from __future__ import annotations

import time

import pytest

from vvaharness.codegraph.security import entry_points, reach, ruleset
from vvaharness.codegraph.security.engine import (
    RawEntryPoint,
    repo_disabled,
    scan_file,
    scan_text,
)
from vvaharness.codegraph.security.enricher import load_sources, scan_sources
from vvaharness.orchestrator.store.reference import fetch_reference

_GO = ('package main\n\nimport (\n\t"database/sql"\n\t"fmt"\n\t"net/http"\n\t"os/exec"\n'
       '\t"html/template"\n\t"os"\n\t"path/filepath"\n)\n\n')


def _java(body: str, imports: str = "") -> str:
    return f"{imports}class A {{\n{body}\n}}\n"


# (case, path, language, source, rule id that must fire, construction it must report)
SINKS = [
    # Python
    ("py concat", "m.py", "python",
     ("import sqlite3\ndef f(x):\n    cur = sqlite3.connect('a').cursor()\n"
     "    cur.execute(\"SELECT * FROM t WHERE a = '\" + x + \"'\")\n"),
     "py.sql.dbapi-execute", "query built by concatenation"),
    ("py f-string", "m.py", "python",
     "def f(cur, x):\n    cur.execute(f\"SELECT * FROM t WHERE a = '{x}'\")\n",
     "py.sql.dbapi-execute", "query built by string formatting"),
    ("py percent", "m.py", "python",
     "def f(cur, x):\n    cur.execute(\"SELECT * FROM t WHERE a = '%s'\" % x)\n",
     "py.sql.dbapi-execute", "query built by string formatting"),
    ("py variable", "m.py", "python",
     "def f(db, x):\n    q = \"SELECT * FROM t WHERE a = '\" + x + \"'\"\n    db.execute(q)\n",
     "py.sql.dbapi-execute", "query built by concatenation"),
    ("py +=", "m.py", "python",
     "def f(db, x):\n    q = \"SELECT * FROM t WHERE \"\n    q += x\n    db.execute(q)\n",
     "py.sql.dbapi-execute", "query built by concatenation"),
    ("py sql text confirms an unknown receiver", "m.py", "python",
     "def f(c, u):\n    c.execute(\"INSERT INTO u VALUES ('%s')\" % u)\n",
     "py.sql.dbapi-execute", "query built by string formatting"),
    ("py pandas read_sql", "m.py", "python",
     "import pandas as pd\ndef f(c, x):\n    pd.read_sql(\"SELECT * FROM t WHERE a = \" + x, c)\n",
     "py.sql.pandas-read-sql", "query built by concatenation"),
    ("py sqlalchemy text", "m.py", "python",
     "from sqlalchemy import text\ndef f(s, x):\n    s.execute(text(f\"SELECT * FROM t WHERE a={x}\"))\n",
     "py.sql.sqlalchemy-text", "query built by string formatting"),
    ("py django raw", "m.py", "python",
     "def f(n):\n    User.objects.raw(\"SELECT * FROM u WHERE n = '%s'\" % n)\n",
     "py.sql.django-raw", "query built by string formatting"),
    ("py django RawSQL", "m.py", "python",
     "from django.db.models.expressions import RawSQL\ndef f(n):\n    RawSQL(\"n = '\" + n + \"'\", [])\n",
     "py.sql.django-rawsql", "query built by concatenation"),
    ("py shell=True across lines", "m.py", "python",
     ("import subprocess\ndef f(h):\n    subprocess.check_output(\n        'ping ' + h,\n"
     "        shell=True)\n"),
     "py.cmd.subprocess", "runs through a shell"),
    ("py argument list", "m.py", "python",
     "import subprocess\ndef f(h):\n    subprocess.run(['ping', h])\n",
     "py.cmd.subprocess", "argument list, no shell"),
    ("py imported Popen", "m.py", "python",
     "from subprocess import Popen\ndef f(c):\n    Popen(c, shell=True)\n",
     "py.cmd.subprocess-imported", "runs through a shell"),
    ("py os.system", "m.py", "python", "import os\ndef f(c):\n    os.system(c)\n",
     "py.cmd.os-shell", "runs through a shell"),
    ("py os.popen", "m.py", "python", "import os\ndef f(c):\n    os.popen(c)\n",
     "py.cmd.os-shell", "runs through a shell"),
    ("py imported system", "m.py", "python", "from os import system\ndef f(c):\n    system(c)\n",
     "py.cmd.os-shell-imported", "runs through a shell"),
    ("py eval", "m.py", "python", "def f(e):\n    eval(e)\n",
     "py.code.eval", "evaluates its argument as code"),
    ("py pickle", "m.py", "python", "import pickle\ndef f(b):\n    pickle.loads(b)\n",
     "py.deser.pickle-family", "deserializes its argument"),
    ("py imported loads from pickle", "m.py", "python",
     "from pickle import loads\ndef f(b):\n    loads(b)\n",
     "py.deser.pickle-imported", "deserializes its argument"),
    ("py yaml.load", "m.py", "python",
     "import yaml\ndef f(t):\n    yaml.load(t, Loader=yaml.Loader)\n",
     "py.deser.yaml-load", "can construct arbitrary Python objects"),
    ("py imported yaml load", "m.py", "python",
     "from yaml import load\ndef f(t):\n    return load(t)\n",
     "py.deser.yaml-imported", "can construct arbitrary Python objects"),
    ("py jsonpickle", "m.py", "python", "import jsonpickle\ndef f(t):\n    jsonpickle.decode(t)\n",
     "py.deser.jsonpickle", "can construct arbitrary Python objects"),
    ("py requests", "m.py", "python",
     "import requests\ndef f(u):\n    requests.get('http://x/' + u)\n",
     "py.ssrf.http-client", "URL built by concatenation"),
    ("py urlopen", "m.py", "python",
     "from urllib.request import urlopen\ndef f(u):\n    urlopen(f'http://{u}/')\n",
     "py.ssrf.urlopen", "URL built by string formatting"),
    ("py open joined", "m.py", "python",
     "import os\ndef f(n):\n    open(os.path.join('/d', n))\n",
     "py.path.open", "path joined from parts"),
    ("py render_template_string", "m.py", "python",
     ("from flask import render_template_string\ndef f(n):\n    "
     "return render_template_string('<h1>' + n + '</h1>')\n"),
     "py.template.render-string", "template built by concatenation"),
    # JavaScript / TypeScript
    ("js exec", "a.js", "javascript",
     "const cp = require('child_process');\nfunction f(u){ cp.exec('ls ' + u); }",
     "js.cmd.child-process-shell", "runs through a shell"),
    ("js destructured exec", "a.js", "javascript",
     "const { exec } = require('child_process');\nfunction f(u){ exec('ls ' + u); }",
     "js.cmd.child-process-exec-destructured", "runs through a shell"),
    ("js spawn", "a.js", "javascript",
     "const { spawn } = require('child_process');\nfunction f(u){ spawn('ls', [u]); }",
     "js.cmd.child-process-spawn", "argument list, no shell"),
    ("js spawn shell", "a.js", "javascript",
     "const cp = require('child_process');\nfunction f(u){ cp.spawn(u, {shell: true}); }",
     "js.cmd.child-process-spawn", "runs through a shell"),
    ("js eval", "a.js", "javascript", "function f(u){ eval(u); }",
     "js.code.eval", "evaluates its argument as code"),
    ("js new Function", "a.js", "javascript", "function f(u){ return new Function('a', u); }",
     "js.code.function-constructor", "compiles its argument as a function body"),
    ("js vm", "a.js", "javascript", "const vm = require('vm');\nfunction f(c){ vm.runInNewContext(c); }",
     "js.code.vm", "evaluates its argument as code"),
    ("js setTimeout string", "a.js", "javascript", "function f(c){ setTimeout('go(' + c + ')', 1); }",
     "js.code.timer-string", "expression built by concatenation"),
    ("js pg concat", "a.js", "javascript",
     "async function f(pool, id){ await pool.query('SELECT * FROM u WHERE id = ' + id); }",
     "js.sql.client-query", "query built by concatenation"),
    ("ts template literal", "a.ts", "typescript",
     "async function f(client: any, id: string){ await client.query(`SELECT * FROM u WHERE id = ${id}`); }",
     "js.sql.client-query", "query built by string formatting"),
    ("js node-serialize", "a.js", "javascript",
     "const s = require('node-serialize');\nfunction f(c){ s.unserialize(c); }",
     "js.deser.node-serialize", "deserializes its argument, evaluating embedded functions"),
    ("js fetch", "a.js", "javascript", "async function f(u){ return fetch('http://api/' + u); }",
     "js.ssrf.http-client", "URL built by concatenation"),
    ("js fs joined", "a.js", "javascript",
     ("const fs = require('fs'); const path = require('path');\n"
     "function f(n){ fs.readFileSync(path.join('/d', n)); }"),
     "js.path.fs", "path joined from parts"),
    ("js sendFile", "a.js", "javascript", "function f(req, res){ res.sendFile('/srv/' + req.query.f); }",
     "js.path.express-send-file", "path built by concatenation"),
    ("js res.send", "a.js", "javascript",
     ("const express = require('express');\n"
     "function f(req, res){ res.send('<h1>' + req.query.n + '</h1>'); }"),
     "js.template.response-body", "response built by concatenation"),
    ("js ejs.render", "a.js", "javascript",
     "const ejs = require('ejs');\nfunction f(t){ ejs.render('<%= x %>' + t); }",
     "js.template.engine-compile", "template built by concatenation"),
    ("js innerHTML", "a.js", "javascript", "function f(el, n){ el.innerHTML = '<b>' + n + '</b>'; }",
     "js.dom.inner-html", "HTML built by concatenation"),
    ("js document.write", "a.js", "javascript", "function f(x, y){ document.write(x + y); }",
     "js.dom.document-write", "HTML built by concatenation"),
    ("js insertAdjacentHTML", "a.js", "javascript",
     "function f(el, a, b){ el.insertAdjacentHTML('beforeend', a + b); }",
     "js.dom.insert-adjacent-html", "HTML built by concatenation"),
    ("tsx dangerouslySetInnerHTML", "a.tsx", "typescript",
     "const C = ({h}: any) => <div dangerouslySetInnerHTML={{__html: h}} />;",
     "js.dom.dangerously-set-inner-html", "inserts raw HTML without React escaping"),
    # Java
    ("java concat", "A.java", "java",
     _java('void f(Statement stmt, String a) throws Exception { '
           'stmt.executeQuery("SELECT * FROM u WHERE n = \'" + a + "\'"); }'),
     "java.sql.jdbc", "query built by concatenation"),
    ("java String.format", "A.java", "java",
     _java('void f(Connection conn, String a) throws Exception { conn.createStatement()'
           '.execute(String.format("SELECT * FROM u WHERE n = \'%s\'", a)); }'),
     "java.sql.jdbc", "query built by string formatting"),
    ("java variable", "A.java", "java",
     _java('void f(Statement st, String a) throws Exception { '
           'String q = "DELETE FROM u WHERE id=" + a; st.executeUpdate(q); }'),
     "java.sql.jdbc", "query built by concatenation"),
    ("java jpa", "A.java", "java",
     _java('void f(EntityManager em, String n) { '
           'em.createQuery("SELECT u FROM User u WHERE u.n = \'" + n + "\'"); }'),
     "java.sql.jpa", "query built by concatenation"),
    ("java jdbcTemplate concat", "A.java", "java",
     _java('void f(JdbcTemplate jdbcTemplate, String n) { '
           'jdbcTemplate.queryForList("SELECT * FROM u WHERE n = \'" + n + "\'"); }'),
     "java.sql.jdbc-template", "query built by concatenation"),
    ("java Runtime.exec", "A.java", "java",
     _java('void f(String c) throws Exception { Runtime.getRuntime().exec("ping " + c); }'),
     "java.cmd.runtime-exec", "no shell; Runtime.exec splits the string on whitespace"),
    ("java sh -c", "A.java", "java",
     _java('void f(String c) throws Exception { '
           'Runtime.getRuntime().exec(new String[]{"sh", "-c", c}); }'),
     "java.cmd.runtime-exec", "runs through a shell"),
    ("java ProcessBuilder", "A.java", "java", _java('void f(String c) { new ProcessBuilder("ls", c); }'),
     "java.cmd.process-builder", "argument list, no shell"),
    ("java ObjectInputStream", "A.java", "java",
     _java('Object f(InputStream in) throws Exception { '
           'return new ObjectInputStream(in).readObject(); }', "import java.io.ObjectInputStream;\n"),
     "java.deser.object-stream", "deserializes Java objects from the stream"),
    ("java default typing", "A.java", "java",
     _java('void f(ObjectMapper m) { m.enableDefaultTyping(); }'),
     "java.deser.polymorphic-typing", "enables polymorphic type handling during deserialization"),
    ("java snakeyaml", "A.java", "java",
     _java('Object f(String s) { return new Yaml().load(s); }', "import org.yaml.snakeyaml.Yaml;\n"),
     "java.deser.xstream-snakeyaml", "can construct arbitrary Java objects"),
    ("java XXE unhardened", "A.java", "java",
     _java('void f() { DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance(); }'),
     "java.xxe.parser-factory", "no DTD or entity hardening seen in this method"),
    ("java XXE hardened", "A.java", "java",
     _java('void f() throws Exception { DocumentBuilderFactory dbf = DocumentBuilderFactory'
           '.newInstance(); dbf.setFeature("http://apache.org/xml/features/disallow-doctype-decl",'
           ' true); }'),
     "java.xxe.parser-factory", "DTD or entity hardening seen in this method"),
    ("java ScriptEngine", "A.java", "java",
     _java('void f(ScriptEngine engine, String s) throws Exception { engine.eval(s); }',
           "import javax.script.ScriptEngine;\n"),
     "java.code.script-engine", "evaluates its argument as script"),
    ("java SpEL", "A.java", "java",
     _java('void f(String e) { new SpelExpressionParser().parseExpression(e); }',
           "import org.springframework.expression.spel.standard.SpelExpressionParser;\n"),
     "java.code.spel", "parses its argument as a SpEL expression"),
    ("java new URL", "A.java", "java",
     _java('void f(String h) throws Exception { new URL("http://" + h + "/x").openConnection(); }'),
     "java.ssrf.url", "URL built by concatenation"),
    ("java RestTemplate", "A.java", "java",
     _java('void f(RestTemplate restTemplate, String h) { '
           'restTemplate.getForObject("http://" + h, String.class); }'),
     "java.ssrf.rest-template", "URL built by concatenation"),
    ("java new File", "A.java", "java", _java('void f(String n) { new File("/data/" + n); }'),
     "java.path.file", "path built by concatenation"),
    # Go
    ("go Sprintf", "m.go", "go",
     _GO + 'func f(db *sql.DB, n string) { db.Query(fmt.Sprintf("SELECT * FROM u WHERE n = \'%s\'", n)) }',
     "go.sql.query", "query built by string formatting"),
    ("go context variant", "m.go", "go",
     _GO + 'func f(ctx context.Context, tx *sql.Tx, n string) { '
           'tx.QueryContext(ctx, "SELECT * FROM u WHERE n = \'" + n + "\'") }',
     "go.sql.query-context", "query built by concatenation"),
    ("go := variable", "m.go", "go",
     _GO + 'func f(db *sql.DB, n string) { q := "SELECT * FROM u WHERE n = \'" + n + "\'"\n'
           '\tdb.Query(q) }',
     "go.sql.query", "query built by concatenation"),
    ("go sh -c", "m.go", "go", _GO + 'func f(c string) { exec.Command("sh", "-c", c).Run() }',
     "go.cmd.exec-command", "runs through a shell"),
    ("go argument list", "m.go", "go", _GO + 'func f(c string) { exec.Command("ls", c).Run() }',
     "go.cmd.exec-command", "argument list, no shell"),
    ("go template.HTML", "m.go", "go",
     _GO + 'func f(s string) template.HTML { return template.HTML("<b>" + s + "</b>") }',
     "go.template.unescaped-type", "HTML built by concatenation"),
    ("go http.Get", "m.go", "go", _GO + 'func f(h string) { http.Get("http://" + h + "/x") }',
     "go.ssrf.http-client", "URL built by concatenation"),
    ("go NewRequest", "m.go", "go",
     _GO + 'func f(h string) { http.NewRequest("GET", fmt.Sprintf("http://%s", h), nil) }',
     "go.ssrf.http-client", "URL built by string formatting"),
    ("go os.Open joined", "m.go", "go",
     _GO + 'func f(n string) { os.Open(filepath.Join("/d", n)) }',
     "go.path.os-file", "path joined from parts"),
    # open-redirect / ldap / nosql
    ("py redirect concat", "m.py", "python",
     "from flask import redirect\ndef f(target):\n    return redirect(\"/x/\" + target)\n",
     "py.redirect.framework-redirect", "URL built by concatenation"),
    ("js res.redirect", "a.js", "javascript",
     "function f(req, res, target){ res.redirect(target); }",
     "js.redirect.res-redirect", ""),
    ("py ldap search concat", "m.py", "python",
     "import ldap3\ndef f(conn, name):\n    conn.search(\"dc=example,dc=com\", \"(cn=\" + name + \")\")\n",
     "py.ldap.search", "query built by concatenation"),
    ("js ldapjs search concat", "a.js", "javascript",
     ("const ldap = require('ldapjs');\n"
     "function f(client, name){ client.search('dc=example,dc=com', '(cn=' + name + ')'); }"),
     "js.ldap.search", "query built by concatenation"),
    ("py pymongo find", "m.py", "python",
     "import pymongo\ndef f(db, q):\n    db.users.find({\"$where\": q})\n",
     "py.nosql.mongo-query", ""),
    ("js mongodb find", "a.js", "javascript",
     "const mongo = require('mongodb');\nfunction f(db, q){ db.collection.find({$where: q}); }",
     "js.nosql.mongo-query", ""),
    ("py hardcoded secret literal", "m.py", "python",
     'DB_PASSWORD = "s3cr3t-value-123"\n',
     "py.secret.literal-assignment", "a credential-shaped literal, not read from config or environment"),
    ("py hashlib md5", "m.py", "python",
     "import hashlib\ndef f(data):\n    return hashlib.md5(data).hexdigest()\n",
     "py.crypto.weak-hash", "broken hash algorithm (not collision-resistant; never for passwords)"),
    ("py hashlib new md5", "m.py", "python",
     "import hashlib\ndef f(data):\n    return hashlib.new(\"md5\", data).hexdigest()\n",
     "py.crypto.weak-hash-new", "broken hash algorithm (not collision-resistant; never for passwords)"),
    ("py cookie missing secure", "m.py", "python",
     "def f(resp):\n    resp.set_cookie(\"session\", \"x\")\n",
     "py.cookie.missing-secure", "cookie set without the Secure flag"),
    ("py cookie missing httponly", "m.py", "python",
     "def f(resp):\n    resp.set_cookie(\"session\", \"x\", secure=True)\n",
     "py.cookie.missing-httponly", "cookie set without the HttpOnly flag"),
    ("py debug flag literal", "m.py", "python", "DEBUG = True\n",
     "py.debug.flag-literal", "debug mode enabled by a literal, not an environment-gated default"),
    ("py debug run kwarg", "m.py", "python",
     "def f(app):\n    app.run(host=\"0.0.0.0\", debug=True)\n",
     "py.debug.run-kwarg", "debug mode enabled on the running server"),
    ("py sensitive log", "m.py", "python",
     "def f(logger, password):\n    logger.info(\"password=\" + password)\n",
     "py.log.sensitive-argument", "logs a credential/token-shaped argument"),
    ("py xxe lxml parse", "m.py", "python",
     "from lxml import etree\ndef f(user_file):\n    return etree.parse(user_file)\n",
     "py.xxe.lxml-parse", "parses XML with no hardened XMLParser visible in this function"),
    ("py secret default arg", "m.py", "python",
     "def login(username, password='admin123'):\n    pass\n",
     "py.secret.default-arg", "a credential-shaped literal used as a function's default argument"),
    ("js secret literal", "a.js", "javascript",
     "const adminPassword = 'abc-def-123';\n",
     "js.secret.literal-assignment", "a credential-shaped literal, not read from config or environment"),
    ("js crypto createHash md5", "a.js", "javascript",
     "function f(data){ return crypto.createHash('md5').update(data).digest('hex'); }",
     "js.crypto.weak-hash", "broken hash algorithm (not collision-resistant; never for passwords)"),
    ("js cookie missing secure", "a.js", "javascript",
     "function f(res){ res.cookie('session', 'x'); }",
     "js.cookie.missing-secure", "cookie set without the Secure flag"),
    ("js cookie missing httponly", "a.js", "javascript",
     "function f(res){ res.cookie('session', 'x', {secure: true}); }",
     "js.cookie.missing-httponly", "cookie set without the HttpOnly flag"),
    ("py weak random", "m.py", "python",
     "import random\ndef f():\n    return random.choice(['a', 'b', 'c'])\n",
     "py.random.non-crypto-prng", "non-cryptographic PRNG -- not safe for a session id, token or password-reset code"),
    ("js weak random", "a.js", "javascript",
     "function f(){ return Math.random().toString(36); }",
     "js.random.math-random", "non-cryptographic PRNG -- not safe for a session id, token or password-reset code"),
    ("py xpath concat", "m.py", "python",
     "def f(tree, name):\n    return tree.xpath(\"//user[name='\" + name + \"']\")\n",
     "py.xpath.lxml-xpath", "query built by concatenation"),
    ("py tls verify false", "m.py", "python",
     "import requests\ndef f(url):\n    return requests.get(url, verify=False)\n",
     "py.tls.requests-verify-false", "certificate verification explicitly disabled"),
    ("py tls verify false with spaces", "m.py", "python",
     "import requests\ndef f(url):\n    return requests.get(url, verify = False)\n",
     "py.tls.requests-verify-false", "certificate verification explicitly disabled"),
    ("py tls unverified context", "m.py", "python",
     "import ssl\ndef f():\n    return ssl._create_unverified_context()\n",
     "py.tls.ssl-unverified-context", "certificate verification explicitly disabled"),
    ("py csrf_exempt", "views.py", "python",
     "from django.views.decorators.csrf import csrf_exempt\n@csrf_exempt\ndef vote(request):\n    pass\n",
     "py.csrf.exempt-decorator", "CSRF protection explicitly exempted for this view"),
    ("py flask-wtf csrf off", "m.py", "python", "app.config['WTF_CSRF_ENABLED'] = False\n",
     "py.csrf.flask-wtf-disabled", "CSRF protection turned off in configuration"),
    ("py django no csrf middleware", "proj/settings.py", "python",
     ("MIDDLEWARE = [\n    'django.middleware.common.CommonMiddleware',\n"
     "    # 'django.middleware.csrf.CsrfViewMiddleware',\n]\n"),
     "py.csrf.django-middleware-missing", "Django's CSRF middleware is not active"),
    ("py flask post route", "m.py", "python",
     "@app.route('/transfer', methods=['POST'])\ndef transfer():\n    session['x'] = 1\n",
     "py.csrf.unprotected-flask-post",
     "a cookie-session state-changing route in an app with no CSRF protection anywhere"),
    ("py aiohttp post route", "m.py", "python",
     "from aiohttp import web\ndef setup(app):\n    app.router.add_post('/x', h)\n",
     "py.csrf.unprotected-aiohttp-post",
     "a cookie-session state-changing route in an app with no active CSRF middleware"),
    ("js express post route", "a.js", "javascript", "app.post('/profile', isLoggedIn, h.update);\n",
     "js.csrf.unprotected-route",
     "a cookie-session state-changing route in an app with no CSRF middleware anywhere"),
    ("py check_password", "m.py", "python",
     "def sign_in(account, secret):\n    return account.check_password(secret)\n",
     "py.throttle.credential-check",
     "a password is verified with no rate limiting or lockout anywhere in the app"),
    ("py password query", "m.py", "python",
     "def login(c, u, p):\n    c.execute(\"SELECT * FROM accounts WHERE login='\" + u + \"' AND password='\" + p + \"'\")\n",
     "py.throttle.password-query",
     "credentials are checked by a database query with no rate limiting or lockout anywhere in the app"),
    ("py login route", "m.py", "python",
     "@app.route('/login', methods=['GET', 'POST'])\ndef login():\n    pass\n",
     "py.throttle.login-route", "a login endpoint with no rate limiting or lockout anywhere in the app"),
    ("js bcrypt compare", "a.js", "javascript",
     "async function f(user, password){ return bcrypt.compare(password, user.hash); }",
     "js.throttle.credential-check",
     "a password is verified with no rate limiting or lockout anywhere in the app"),
    ("js login route", "a.js", "javascript", "router.post('/api/auth/login', h.login);\n",
     "js.throttle.login-route", "a login endpoint with no rate limiting or lockout anywhere in the app"),
    ("py session identity", "m.py", "python",
     "def sign_in(session, account):\n    session['account_id'] = account.id\n",
     "py.session.identity-without-rotation",
     "the session is bound to a user without issuing a new session identifier"),
    ("py session id from input", "m.py", "python",
     "def f(cookie, value):\n    cookie['session_id'] = value\n",
     "py.session.id-from-input",
     "a session identifier cookie is set from a value that is not freshly generated here"),
    ("js session identity", "a.js", "javascript",
     "function f(req, user){ req.session.userId = user._id; }",
     "js.session.identity-without-rotation",
     "the session is bound to a user without regenerating the session identifier"),
    ("py get by request id", "m.py", "python",
     "def view(request):\n    return Invoice.objects.get(pk=request.GET['id'])\n",
     "py.ownership.get-by-request-id",
     "an object is looked up by a caller-supplied id with no owner or tenant in the same lookup"),
    ("js find by request id", "a.js", "javascript",
     "async function f(req){ return Order.findById(req.params.id); }",
     "js.ownership.find-by-request-id",
     "an object is looked up by a caller-supplied id with no owner or tenant in the same lookup"),
    ("py flask-cors credentials", "m.py", "python", "CORS(app, supports_credentials=True)\n",
     "py.cors.credentials-any-origin",
     "credentialed cross-origin requests are allowed without an explicit origin allowlist"),
    ("py django cors allow all", "settings.py", "python",
     "CORS_ORIGIN_ALLOW_ALL = True\nCORS_ALLOW_CREDENTIALS = True\n",
     "py.cors.allow-all-setting", "every origin may make credentialed cross-origin requests"),
    ("py reflected origin", "m.py", "python",
     ("def f(resp, request):\n    resp.headers['Access-Control-Allow-Origin'] = request.headers.get('Origin')\n"
     "    resp.headers['Access-Control-Allow-Credentials'] = 'true'\n"),
     "py.cors.reflected-origin", "the allowed origin is the request's own Origin"),
    ("js cors credentials", "a.js", "javascript", "app.use(cors({origin: true, credentials: true}));\n",
     "js.cors.permissive-middleware",
     "credentialed cross-origin requests are allowed without an explicit origin allowlist"),
    ("ts nest enableCors", "a.ts", "typescript", "app.enableCors({ origin: true, credentials: true });\n",
     "js.cors.enable-cors-credentials",
     "credentialed cross-origin requests are allowed without an explicit origin allowlist"),
    ("js reflected origin", "a.js", "javascript",
     ("function f(req, res){ res.setHeader('Access-Control-Allow-Origin', req.headers.origin);\n"
     "  res.setHeader('Access-Control-Allow-Credentials', 'true'); }"),
     "js.cors.reflected-origin-header", "the allowed origin is the request's own Origin"),
    ("js wildcard with credentials", "a.js", "javascript",
     ("function f(res){ res.header('Access-Control-Allow-Origin', '*');"
     " res.header('Access-Control-Allow-Credentials', 'true'); }"),
     "js.cors.wildcard-with-credentials", "every origin is allowed while credentialed requests are enabled"),
    ("js helmet csp off", "a.js", "javascript", "app.use(helmet({ contentSecurityPolicy: false }));\n",
     "js.headers.helmet-protection-off", "a helmet security header is explicitly disabled"),
    ("py django no frame middleware", "settings.py", "python",
     "MIDDLEWARE = [\n    'django.contrib.sessions.middleware.SessionMiddleware',\n]\n",
     "py.headers.django-frame-middleware-missing",
     "Django's clickjacking protection middleware is not active"),
    ("py django nosniff off", "settings.py", "python", "SECURE_CONTENT_TYPE_NOSNIFF = False\n",
     "py.headers.secure-setting-off", "a Django security-header setting is explicitly disabled"),
    ("py exception returned", "m.py", "python",
     "def f():\n    try:\n        run()\n    except Exception as e:\n        return str(e)\n",
     "py.error.exception-in-response", "the caught exception's text is sent back to the caller"),
    ("py traceback content", "m.py", "python",
     ("import traceback\ndef f():\n    try:\n        run()\n    except Exception:\n"
     "        content = traceback.format_exc()\n"),
     "py.error.exception-in-response", "the caught exception's text is sent back to the caller"),
    ("js error in response", "a.js", "javascript",
     "function f(req, res){ db.q(function(err){ if (err) res.status(500).send(err.message); }); }",
     "js.error.exception-in-response", "a caught error's message or stack is sent back to the caller"),
    ("py md5 of password", "m.py", "python",
     "import hashlib\ndef f(password):\n    return hashlib.md5(password.encode()).hexdigest()\n",
     "py.pwhash.fast-hash-of-password",
     "a password is hashed with a fast, unsalted digest instead of a password hashing function"),
    ("py bare md5 of password", "m.py", "python",
     "from hashlib import md5\ndef store_password(password):\n    return md5(password.encode()).hexdigest()\n",
     "py.pwhash.bare-md5-of-password",
     "a password is hashed with a fast, unsalted digest instead of a password hashing function"),
    ("js sha256 of password", "a.js", "javascript",
     "function f(password){ return crypto.createHash('sha256').update(password).digest('hex'); }",
     "js.pwhash.fast-hash-of-password",
     "a password is hashed with a fast digest instead of a password hashing function"),
    ("js md5 library of password", "a.js", "javascript",
     "function f(password){ return md5(password); }",
     "js.pwhash.md5-library", "a password is hashed with a fast digest instead of a password hashing function"),
    ("py password insert", "m.py", "python",
     "def f(c, rows):\n    c.executemany('INSERT INTO users(name, password) VALUES(?, ?)', rows)\n",
     "py.plaintext.password-stored-by-sql", "a password column is written with no hashing visible at the write"),
    ("py password attribute", "m.py", "python",
     "def f(user, form):\n    user.password = form['password']\n",
     "py.plaintext.password-attribute", "a password field is assigned with no hashing visible at the assignment"),
    ("py password compare", "m.py", "python",
     "def f(user, password):\n    return user.password == password\n",
     "py.plaintext.password-compare",
     "a stored password is compared directly with the submitted one, so it is kept in plaintext"),
    ("js password stored", "a.js", "javascript",
     "function f(req){ return User.create({ name: req.body.name, password: req.body.password }); }",
     "js.plaintext.password-in-stored-object", "a password field is written with no hashing visible at the write"),
    ("js password compare", "a.js", "javascript",
     "function f(user, password){ return user.password === password; }",
     "js.plaintext.password-compare",
     "a stored password is compared directly with the submitted one, so it is kept in plaintext"),
    ("js http server only", "a.js", "javascript", "http.createServer(app).listen(80);\n",
     "js.transport.http-server-only",
     "the app serves authenticated sessions over plain HTTP and never starts a TLS server"),
    ("py autoescape off", "m.py", "python", "env = Environment(loader=l, autoescape=False)\n",
     "py.template.autoescape-disabled", "template auto-escaping is turned off for the whole environment"),
    ("py html by formatting", "m.py", "python",
     "from http.server import BaseHTTPRequestHandler\ndef f(rows):\n    return '<li>%s</li>' % rows\n",
     "py.template.html-built-by-formatting",
     "HTML is assembled by formatting values into markup with no escaping at the build"),
    ("js autoescape off", "a.js", "javascript", "swig.setDefaults({ autoescape: false });\n",
     "js.template.autoescape-disabled", "template auto-escaping is turned off for the whole engine"),
    ("py secret key literal", "m.py", "python", "app.secret_key = 'super-secret-signing'\n",
     "py.secret.key-literal", "a signing or encryption key is a literal in source"),
    ("py password compared to literal", "m.py", "python",
     "def f(username, password):\n    return password == 'hunter2'\n",
     "py.secret.compared-to-literal", "a credential is checked against a value written in the source"),
    ("js cookie secret literal", "a.js", "javascript",
     "module.exports = { cookieSecret: 'session_cookie_secret_key' };\n",
     "js.secret.key-literal", "a signing or encryption key is a literal in source"),
    ("js jwt literal key", "a.js", "javascript",
     "const jwt = require('jsonwebtoken');\nfunction f(u){ return jwt.sign(u, 'mysecret'); }",
     "js.secret.jwt-literal-key", "tokens are signed or verified with a key written in the source"),
    ("js password compared to literal", "a.js", "javascript",
     "function f(password){ return password === 'hunter2'; }",
     "js.secret.compared-to-literal", "a credential is checked against a value written in the source"),
    ("py cookie setting off", "settings.py", "python", "SESSION_COOKIE_SECURE = False\n",
     "py.cookie.setting-off", "a framework cookie-security setting is explicitly disabled"),
    ("py cookie flag false kwarg", "m.py", "python",
     "store = EncryptedCookieStorage(key, httponly=False)\n",
     "py.cookie.flag-false-kwarg", "a cookie or session store is created with HttpOnly or Secure turned off"),
    ("py simplecookie no flags", "m.py", "python",
     "from http.cookies import SimpleCookie\ndef render_cookie(cookie):\n    return cookie.output()\n",
     "py.cookie.simplecookie-without-flags",
     "a cookie is serialized with no HttpOnly or Secure attribute set anywhere in the app"),
    ("js session without secure", "a.js", "javascript",
     "app.use(session({ secret: s, resave: true }));\n",
     "js.cookie.session-middleware-flags", "the session middleware issues its cookie without the Secure flag"),
    ("js cookie flag false", "a.js", "javascript",
     "app.use(session({ cookie: { httpOnly: false } }));\n",
     "js.cookie.flag-false", "a cookie is configured with HttpOnly or Secure explicitly false"),
    ("py verify false kwarg", "m.py", "python",
     "def f(session, url):\n    return session.get(url, verify=False)\n",
     "py.tls.verify-false-kwarg", "certificate verification explicitly disabled"),
    ("py cert none", "m.py", "python", "import ssl\nctx.verify_mode = ssl.CERT_NONE\n",
     "py.tls.cert-none", "certificate verification explicitly disabled"),
    ("py weak tls protocol", "m.py", "python",
     "import ssl\nctx = ssl.SSLContext(ssl.PROTOCOL_TLSv1)\n",
     "py.tls.weak-protocol", "an obsolete SSL/TLS protocol version is allowed"),
    ("js reject unauthorized false", "a.js", "javascript",
     "https.request({ host: h, rejectUnauthorized: false });\n",
     "js.tls.reject-unauthorized-false", "certificate verification explicitly disabled"),
    ("js node tls env off", "a.js", "javascript", "process.env.NODE_TLS_REJECT_UNAUTHORIZED = '0';\n",
     "js.tls.node-tls-env-off", "certificate verification disabled for the whole process"),
    ("go insecure skip verify", "m.go", "go",
     _GO + 'func f() *tls.Config { return &tls.Config{InsecureSkipVerify: true} }',
     "go.tls.insecure-skip-verify", "certificate verification explicitly disabled"),
    ("py des cipher", "m.py", "python",
     "from Crypto.Cipher import DES\ndef f(k):\n    return DES.new(k, DES.MODE_ECB)\n",
     "py.crypto.weak-cipher", "broken or weak cipher, or ECB mode"),
    ("py bare md5", "m.py", "python", "from hashlib import md5\ndef f(d):\n    return md5(d)\n",
     "py.crypto.weak-hash-import", "broken hash algorithm (not collision-resistant; never for passwords)"),
    ("js des cipher", "a.js", "javascript",
     "function f(k, iv){ return crypto.createCipheriv('des-ede3', k, iv); }",
     "js.crypto.weak-cipher", "broken or weak cipher, deprecated key derivation, or ECB mode"),
    ("js required crypto md5", "a.js", "javascript",
     "function f(d){ return require('crypto').createHash('md5').update(d); }",
     "js.crypto.weak-hash-any", "broken hash algorithm (not collision-resistant; never for passwords)"),
    ("java md5 digest", "A.java", "java", _java('void f() throws Exception { MessageDigest.getInstance("MD5"); }'),
     "java.crypto.weak-digest", "broken hash or cipher algorithm"),
    ("java aes default ecb", "A.java", "java", _java('void f() throws Exception { Cipher.getInstance("AES"); }'),
     "java.crypto.ecb-mode", "block cipher in ECB mode (the provider default when no mode is named)"),
    ("js sensitive log", "a.js", "javascript",
     "function f(user, password){ console.log('login', user, password); }",
     "js.log.sensitive-argument", "logs a credential/token-shaped argument"),
    ("py debug attribute", "m.py", "python", "app.debug = True\n",
     "py.debug.attribute-or-config", "debug mode enabled by a literal, not an environment-gated default"),
    ("py aiohttp debug kwarg", "m.py", "python", "server = web.Application(debug=True)\n",
     "py.debug.run-kwarg", "debug mode enabled on the running server"),
    ("js error handler", "a.js", "javascript",
     "const errorHandler = require('errorhandler');\napp.use(errorHandler());\n",
     "js.debug.dev-error-handler", "the development error handler, which shows stack traces, is always on"),
    ("js node env development", "a.js", "javascript", "process.env.NODE_ENV = 'development';\n",
     "js.debug.env-development", "the app is forced into development mode by a literal"),
    ("js mongodb query built from the request", "a.js", "javascript",
     ("const mongo = require('mongodb');\nasync function f(req, db){\n  const q = { name: req.body.name };\n"
     "  return db.collection('n').find(q);\n}"),
     "js.nosql.mongo-query-built", ""),
    ("js mongo $where built by interpolation in a helper", "a.js", "javascript",
     ("function f(col, t){\n  const c = () => ({ $where: `this.stocks > '${t}'` });\n"
     "  return col.find(c());\n}"),
     "js.nosql.mongo-query-where-built", ""),
    ("py pymongo query two assignments from the request", "m.py", "python",
     ("from pymongo import MongoClient\nasync def f(request):\n    payload = await request.json()\n"
     "    query = payload.get('filter', payload)\n    return MongoClient('x').db.c.find_one(query)\n"),
     "py.nosql.mongo-query-built", ""),
    ("js mongoose query from destructured request fields", "a.js", "javascript",
     ("const mongoose = require('mongoose');\nasync function f(req){\n"
     "  const { username, password } = req.body;\n  return User.findOne({ username, password });\n}"),
     "js.nosql.mongo-query-built", ""),
    ("py pymongo query built from the request", "m.py", "python",
     "import pymongo\ndef f(db, request):\n    q = {'name': request.args['n']}\n    return db.users.find(q)\n",
     "py.nosql.mongo-query-built", ""),
    # access-control
    ("py django media served", "urls.py", "python",
     "urlpatterns = [] + static(settings.MEDIA_URL, document_root=settings.MEDIA_ROOT)\n",
     "py.access.django-media-served", "user-uploaded files under MEDIA_ROOT are served to anyone who has the URL"),
    ("py lxml entity parser", "m.py", "python",
     "from lxml import etree\nparser = etree.XMLParser(resolve_entities=True)\n",
     "py.xxe.lxml-entity-parser", "an XML parser is built with entity resolution or DTD loading switched on"),
    ("py lxml dotted etree", "m.py", "python",
     "import lxml.etree\ndef f(x):\n    return lxml.etree.fromstring(x)\n",
     "py.xxe.lxml-parse", "parses XML with no hardened XMLParser visible in this function"),
    ("js libxml noent", "a.js", "javascript",
     "const libxml = require('libxmljs');\nfunction f(x){ return libxml.parseXml(x, {noent: true}); }",
     "js.xxe.libxml-noent", "XML parsed with external entity substitution switched on")
]

# Name-only lookalikes and literal noise: no rule may fire on these.
NOT_SINKS = [
    ("js weak random in seed data", "prisma/seed.ts", "typescript",
     "const qty = 1 + Math.floor(Math.random() * 3);\n"),
    ("py weak random in a seed command", "app/management/commands/seed_data.py", "python",
     "import random\ndef h():\n    return random.choice(['a', 'b'])\n"),
    ("js drizzle sql tagged template", "a.ts", "typescript",
     "async function f(db, t){ await db.execute(sql`SELECT * FROM x WHERE a = ${t}`); }"),
    ("py sqlalchemy core statement", "m.py", "python",
     "def f(db, uid):\n    db.execute(select(User).where(User.id == uid))\n"),
    ("js same-origin relative fetch", "server/a.ts", "typescript",
     "async function f(id){ await fetch(`/api/items/${id}`); }"),
    ("js fetch in frontend code", "frontend/src/api.ts", "typescript",
     "async function f(u){ await fetch(u); }"),
    ("js fetch in a client component", "src/app/page.ts", "typescript",
     "'use client';\nasync function f(u){ await fetch(u); }"),
    ("js fetch credentials mode", "a.js", "javascript",
     "const o = { method: 'POST', credentials: 'include' };\n"),
    ("py pymongo query from a constant two assignments away", "m.py", "python",
     ("from pymongo import MongoClient\ndef f():\n    name = 'fixed'\n    q = {'name': name}\n"
     "    return MongoClient('x').db.c.find_one(q)\n")),
    ("js mongo $where fixed string", "a.js", "javascript",
     "function f(col){\n  const c = () => ({ $where: 'this.stocks > 5' });\n  return col.find(c());\n}"),
    ("py qmark", "m.py", "python",
     "def f(cur, x):\n    cur.execute(\"SELECT * FROM t WHERE a = ?\", (x,))\n"),
    ("py fixed", "m.py", "python", "def f(cur):\n    cur.execute(\"SELECT 1\")\n"),
    ("js bound", "a.js", "javascript",
     "async function f(db, id){ await db.query('SELECT * FROM u WHERE id = $1', [id]); }"),
    ("java jdbcTemplate bound", "A.java", "java",
     _java('void f(JdbcTemplate jdbcTemplate, String n) { '
           'jdbcTemplate.queryForList("SELECT * FROM u WHERE n = ?", n); }')),
    ("go bound", "m.go", "go",
     _GO + 'func f(db *sql.DB, n string) { db.QueryRow("SELECT * FROM u WHERE n = $1", n) }'),
    ("pandas df.query", "m.py", "python", "def f(df, e):\n    return df.query(e)\n"),
    ("ORM session.query", "m.py", "python", "def f(session, U):\n    return session.query(U)\n"),
    ("executor.execute", "m.py", "python", "def f(executor, t):\n    executor.execute(t)\n"),
    ("graphql schema.execute", "m.py", "python", "def f(schema, d):\n    schema.execute(d)\n"),
    ("eval of a literal", "m.py", "python", "def f():\n    eval('1+1')\n"),
    ("loads from json", "m.py", "python", "from json import loads\ndef f(b):\n    loads(b)\n"),
    ("yaml SafeLoader", "m.py", "python",
     "import yaml\ndef f(t):\n    yaml.load(t, Loader=yaml.SafeLoader)\n"),
    ("commented-out call", "m.py", "python", "def f(c):\n    # c.execute(\"SELECT 1\")\n    pass\n"),
    ("fixed URL", "m.py", "python", "import requests\ndef f():\n    requests.get('http://x/')\n"),
    ("open of a parameter", "m.py", "python", "def f(p):\n    open(p)\n"),
    ("regex exec", "a.js", "javascript",
     "const cp = require('child_process');\nfunction f(u){ /x/.exec(u); }"),
    ("jquery query", "a.js", "javascript", "function f(el){ return $(el).query('x'); }"),
    ("search index query", "a.js", "javascript", "function f(index, q){ return index.query(q); }"),
    ("res.send of a variable", "a.js", "javascript",
     "const express = require('express');\nfunction f(req, res){ res.send(data); }"),
    ("thread pool execute", "A.java", "java", _java('void f(ExecutorService pool, Runnable r) { pool.execute(r); }')),
    ("new File of a parameter", "A.java", "java", _java('void f(String n) { new File(n); }')),
    ("cache Get", "m.go", "go", _GO + 'func f(cache *Cache, k string) { cache.Get(k) }'),
    ("os.Open of a parameter", "m.go", "go", _GO + 'func f(n string) { os.Open(n) }'),
    ("password hashed with bcrypt", "m.py", "python",
     "def f(user, form):\n    user.password = bcrypt.hashpw(form['password'], salt)\n"),
    ("password label message", "a.js", "javascript", "const passwordLabel = 'Enter your password';\n"),
    ("cors with an explicit origin", "a.js", "javascript",
     "app.use(cors({origin: 'https://app.example.com', credentials: true}));\n"),
    ("exception logged not returned", "m.py", "python",
     "def f(log):\n    try:\n        run()\n    except Exception as e:\n        log.warning('failed')\n"),
    ("object fetched with its owner", "a.js", "javascript",
     "async function f(req){ return Order.findOne({ _id: req.params.id, owner: req.user.id }); }"),
    ("env-sourced secret", "m.py", "python", "import os\nSECRET_KEY = os.environ['SECRET_KEY']\n"),
    ("jquery cookie plugin", "a.js", "javascript", "function f(v){ $.cookie('theme', v); }"),
    ("wildcard origin without credentials", "a.js", "javascript",
     "function f(res){ res.header('Access-Control-Allow-Origin', '*'); }"),
    ("mongo query of fixed fields", "a.js", "javascript",
     "const mongo = require('mongodb');\nfunction f(db, name){ return db.collection('u').findOne({ name: name }); }"),
    ("user record with selected fields", "a.js", "javascript",
     ("async function f(req, res){\n  const user = await prisma.user.findUnique({ where: { id: 1 }, select: { name: true } });\n"
     "  res.json(user);\n}")),
    ("postMessage to a named origin", "a.js", "javascript",
     "function f(w, t){ w.postMessage(t, 'https://app.example.com'); }"),
    ("js admin route with a role check", "routes.js", "javascript",
     "router.get('/admin/users', auth.isAuthenticated, requireAdmin, admin.listUsers);\n"),
    ("py django view with a user check", "app/views.py", "python",
     "def invoice_detail(request, pk):\n    if not request.user.is_authenticated:\n        return redirect('/')\n"),
    ("py serializer without secrets", "models.py", "python",
     "class User:\n    def serialize(self):\n        return {'name': self.name, 'email': self.email}\n"),
    ("cors reflected origin without credentials", "a.js", "javascript",
     "function f(req, res){ res.setHeader('Access-Control-Allow-Origin', req.headers.origin); }"),
    ("cors origin callback with an allowlist", "a.js", "javascript",
     "app.use(cors({ origin(o, cb) { cb(null, ALLOWED.includes(o)); }, credentials: true }));\n"),
    ("object fetched by path id", "views.py", "python",
     "@login_required\ndef view(request, pk):\n    return get_object_or_404(Invoice, pk=pk)\n"),
    ("js lookup in a handler that checks the caller", "a.js", "javascript",
     ("async function f(req){\n  const o = await Order.findById(req.params.id);\n"
     "  if (o.ownerId !== req.user.id) throw new Error('forbidden');\n  return o;\n}")),
    ("py lookup in a view that checks the caller", "m.py", "python",
     ("def view(request):\n    inv = Invoice.objects.get(pk=request.GET['id'])\n"
     "    if inv.owner != request.user:\n        raise PermissionDenied\n    return inv\n")),
    ("js cookie cleared with an empty value", "a.js", "javascript",
     "function f(res){ res.cookie('session', '', { maxAge: 0 }); }"),
    ("js cookie secure from config", "a.js", "javascript",
     "function f(res, v){ res.cookie('session', v, { secure: isProd, httpOnly: true }); }"),
    ("py cookie cleared with an empty value", "m.py", "python",
     "def f(resp):\n    resp.set_cookie(\"session\", \"\", max_age=0)\n"),
    ("js file under the module directory", "server/a.js", "javascript",
     "const fs = require('fs');\nfunction f(){ return fs.readFileSync(path.join(__dirname, 'schema.sql')); }"),
    ("js fs in frontend code", "client/src/a.js", "javascript",
     ("const fs = require('fs'); const path = require('path');\n"
     "function f(n){ fs.readFileSync(path.join('/d', n)); }")),
    ("py redirect to a named route", "m.py", "python",
     "from flask import redirect, url_for\ndef f():\n    return redirect(url_for('index'))\n"),
    ("js confirm-password match", "a.js", "javascript",
     "function f(password, confirmPassword){ if (password !== confirmPassword) return 1; }"),
    ("js error object logged beside a label", "a.js", "javascript",
     "function f(error){ console.error('Reset password error:', error); }"),
    ("js credential printed by a seed script", "prisma/seed.ts", "typescript",
     "const password = 'x';\nconsole.log('Demo password:', password);\n"),
    ("js fetch to a constant base URL", "server/a.ts", "typescript",
     "async function f(id){ await fetch(`${PARTNER_BASE_URL}/items/${id}`); }"),
    ("js fetch of a constant URL", "server/a.ts", "typescript",
     "async function f(){ await fetch(LLM_GATEWAY_URL, { method: 'POST' }); }"),
]

# Routes the access-control rules must leave alone; other families may still fire on them.
NOT_ACCESS_SINKS = [
    ("js route with auth middleware", "routes.js", "javascript",
     "router.post('/v2/profile', validateToken, controller.update);\n"),
    ("js public login route", "routes.js", "javascript", "router.post('/v2/login', controller.login);\n"),
    ("py flask post with login", "views.py", "python",
     ("from flask import Blueprint\nbp = Blueprint('b', __name__)\n"
     "@bp.route('/transfer', methods=['POST'])\n@login_required\ndef transfer():\n    pass\n")),
]


# (case, path, text, rule id that must fire, line it must report)
TEXT_SINKS = [
    ("commented-out csrf middleware", "app.py",
     "app = Application(middlewares=[\n    auth_middleware,\n    # csrf_middleware,\n])\n",
     "text.csrf.commented-out-middleware", 3),
    ("django post form without token", "app/templates/rsvp.html",
     '<form method="POST">\n<input name="guests">\n</form>\n',
     "text.csrf.template-post-form-without-token", 1),
    ("x-xss-protection off", "h.py", "headers['X-XSS-Protection'] = '0'\n",
     "text.headers.xss-protection-disabled", 1),
    ("weak csp", "h.py", "headers['Content-Security-Policy'] = \"script-src 'self' 'unsafe-eval'\"\n",
     "text.headers.weak-csp", 1),
    ("frame options allowall", "settings.py", "X_FRAME_OPTIONS = 'ALLOWALL'\n",
     "text.headers.frame-options-allowall", 1),
    ("error stack in template", "views/error.html", "<pre>\n{{ error.stack }}\n</pre>\n",
     "text.error.detail-in-template", 2),
    ("password in get form", "templates/signin.html",
     '<form method="GET" action="/auth">\n<input type="password" name="p">\n</form>\n',
     "text.creds.password-form-get", 1),
    ("db tls disabled", ".env", "DATABASE_URL=postgres://h/db?sslmode=disable\n",
     "text.transport.db-tls-disabled", 1),
    ("env secret", ".env", "APP_NAME=demo\nJWT_SECRET=4f9a8b7c6d5e\n", "text.secret.env-assignment", 2),
    ("config password", "config.xml", "<db>\n  <password>Adm1nPa55</password>\n</db>\n",
     "text.secret.config-password", 2),
    ("private key", "certs/server.key", "-----BEGIN RSA PRIVATE KEY-----\nMIIE\n",
     "text.secret.private-key-block", 1),
    ("safe filter", "templates/c.html", "<p>{{ comment.body|safe }}</p>\n", "text.template.safe-filter", 1),
    ("autoescape block off", "templates/c.html", "{% autoescape false %}\n{{ x }}\n{% endautoescape %}\n",
     "text.template.autoescape-block-off", 1),
    ("ejs unescaped", "views/p.ejs", "<p><%- user.bio %></p>\n", "text.template.unescaped-tag", 1),
    ("jsp expression", "page.jsp", "<p><%= request.getParameter(\"q\") %></p>\n",
     "text.template.jsp-expression", 1),
    ("vue v-html", "src/C.vue", '<div v-html="post.body"></div>\n', "text.template.raw-html-binding", 1),
    ("pug unescaped", "views/p.pug", "p!= user.bio\n", "text.template.pug-unescaped", 1),
    ("output with autoescape off", "templates/c.jinja2", "<td>{{ comment.body }}</td>\n",
     "text.template.output-with-autoescape-off", 1),
]

NOT_TEXT_SINKS = [
    ("package name ending in token", "package.json", '{\n  "@types/jsonwebtoken": "^9.0.5",\n}\n'),
    ("post form with token", "templates/t.html",
     '<form method="post">\n{% csrf_token %}\n<input name="a">\n</form>\n'),
    ("django post form to an external action", "app/templates/pay.html",
     '<form method="post" action="https://pay.example.com/checkout">\n<input name="a">\n</form>\n'),
    ("escaped output", "templates/c.html", "<p>{{ comment.body }}</p>\n"),
    ("placeholder url credentials", "config.py", "DB = 'postgres://user:password@localhost/app'\n"),
    ("localhost endpoint", "client.py", "API = 'http://localhost:8000/v1'\n"),
    ("env reference", ".env", "JWT_SECRET=${JWT_SECRET}\n"),
    ("example env file", ".env.example", "JWT_SECRET=4f9a8b7c6d5e\n"),
    ("autoescape-off function output", "templates/c.jinja2", "<input value=\"{{ csrf_token() }}\">\n"),
    ("autoescape-off id output", "templates/c.jinja2", "<a href=\"/items/{{ item.id }}\">\n"),
    ("password form by post", "templates/signin.html",
     '<form method="post">\n<input type="hidden" name="_csrf">\n<input type="password" name="p">\n</form>\n'),
    ("password form submitted by angular", "src/app/login.component.html",
     '<form [formGroup]="f" (ngSubmit)="login()">\n<input type="password" formControlName="p">\n</form>\n'),
    ("password form submitted by vue", "src/views/Login.vue",
     '<form @submit.prevent="submit">\n<input type="password" v-model="p">\n</form>\n'),
]


@pytest.mark.parametrize(("case", "path", "text", "rule_id", "line"), TEXT_SINKS,
                         ids=[c[0] for c in TEXT_SINKS])
def test_text_rules(case, path, text, rule_id, line) -> None:
    assert (rule_id, line) in {(s.rule_id, s.line1) for s in scan_text(path, text)}


@pytest.mark.parametrize(("case", "path", "text"), NOT_TEXT_SINKS, ids=[c[0] for c in NOT_TEXT_SINKS])
def test_text_lookalikes_are_not_sinks(case, path, text) -> None:
    assert [s.rule_id for s in scan_text(path, text, repo_disabled([text]))] == []


# (case, path, language, source, rule id that must fire, entry point label it must produce)
ENTRY_POINTS = [
    ("flask route", "app.py", "python",
     "from flask import Flask\napp = Flask(__name__)\n@app.route('/x')\ndef view():\n    pass\n",
     "py.entry.route-decorator", "route /x"),
    ("fastapi get", "app.py", "python",
     ("from fastapi import APIRouter\nrouter = APIRouter()\n@router.get('/u/{i}')\nasync def u(i):\n"
     "    pass\n"),
     "py.entry.route-decorator", "GET /u/{i}"),
    ("drf api_view", "views.py", "python",
     "from rest_framework.decorators import api_view\n@api_view(['GET'])\ndef v(request):\n    pass\n",
     "py.entry.django-view-decorator", "http-route v"),
    ("django urls", "app/urls.py", "python",
     "from django.urls import path\nfrom . import views\nurlpatterns = [path('u/', views.user_view)]\n",
     "py.entry.django-urls", "urls.py user_view"),
    ("django class view", "app/urls.py", "python",
     "urlpatterns = [path('l/', views.Login.as_view())]\n",
     "py.entry.django-urls-class-view", "urls.py Login"),
    ("stdlib do_GET", "s.py", "python",
     ("from http.server import BaseHTTPRequestHandler\nclass H(BaseHTTPRequestHandler):\n"
     "    def do_GET(self):\n        pass\n    def helper(self):\n        pass\n"),
     "py.entry.http-server-do-handler", "HTTP do_GET"),
    ("__main__ block", "cli.py", "python",
     "def main():\n    pass\nif __name__ == '__main__':\n    main()\n",
     "py.entry.main-block", "cli cli.py"),
    ("click command", "cli.py", "python",
     "import click\n@click.command()\ndef run():\n    pass\n",
     "py.entry.cli-command", "cli run"),
    ("celery task", "t.py", "python",
     "from celery import shared_task\n@shared_task\ndef job(x):\n    pass\n",
     "py.entry.celery-task", "task job"),
    ("lambda handler", "h.py", "python", "def lambda_handler(event, context):\n    pass\n",
     "py.entry.lambda-handler", "lambda lambda_handler"),
    ("express route with middleware", "s.js", "javascript",
     ("const express = require('express');\nconst app = express();\n"
     "app.get('/users/:id', auth, (req, res) => { lookup(req.params.id); });\n"),
     "js.entry.router-verb", "GET /users/:id"),
    ("nest controller", "c.ts", "typescript",
     ("import { Controller, Get } from '@nestjs/common';\n@Controller('u')\nclass U {\n"
     "  @Get(':id')\n  @UseGuards(A)\n  find(id: string) { return id; }\n  helper() {}\n}"),
     "js.entry.nest-route", "GET :id"),
    ("next app route", "app/api/users/route.ts", "typescript",
     "export async function GET(req: Request) { return new Response('x'); }",
     "js.entry.next-route-handler", "GET app/api/users/route.ts"),
    ("next pages api", "pages/api/u.js", "javascript",
     "export default function handler(req, res) { res.json({}); }",
     "js.entry.next-pages-api", "API pages/api/u.js"),
    ("node lambda", "h.js", "javascript", "exports.handler = async (event, context) => { return event; };",
     "js.entry.lambda-handler", "lambda h.js"),
    ("require.main", "cli.js", "javascript", "function run(){}\nif (require.main === module) { run(); }",
     "js.entry.main-module", "cli cli.js"),
    ("spring mapping", "A.java", "java",
     _java('@GetMapping("/users/{id}")\npublic User get(@PathVariable String id) { return null; }'),
     "java.entry.spring-mapping", "GET /users/{id}"),
    ("jax-rs", "A.java", "java", _java('@GET\npublic String x() { return ""; }', "import jakarta.ws.rs.GET;\n"),
     "java.entry.jaxrs", "GET"),
    ("servlet", "S.java", "java",
     ("public class S extends HttpServlet {\n protected void doGet(HttpServletRequest r, "
     "HttpServletResponse s) {}\n}"),
     "java.entry.servlet", "servlet doGet"),
    ("kafka listener", "A.java", "java", _java('@KafkaListener(topics = "t")\npublic void on(String m) {}'),
     "java.entry.message-listener", "listener on"),
    ("java main", "A.java", "java", _java('public static void main(String[] args) {}'),
     "java.entry.main", "cli A.java"),
    ("net/http HandleFunc", "m.go", "go",
     _GO + 'func h(w http.ResponseWriter, r *http.Request) {}\n'
           'func main() { http.HandleFunc("/x", h) }',
     "go.entry.handle-func", "HTTP /x"),
    ("gin verb", "m.go", "go",
     ('package api\nimport "github.com/gin-gonic/gin"\nfunc list(c *gin.Context) {}\n'
     'func setup(r *gin.Engine) { r.GET("/users", list) }'),
     "go.entry.router-verb", "GET /users"),
    ("handler signature", "m.go", "go",
     _GO + 'func h(w http.ResponseWriter, r *http.Request) {}',
     "go.entry.handler-signature", "HTTP handler h"),
    ("go lambda", "m.go", "go",
     ('package main\nimport "github.com/aws/aws-lambda-go/lambda"\nfunc handle() {}\n'
     'func main() { lambda.Start(handle) }'),
     "go.entry.lambda-start", "lambda handle"),
    ("go main", "m.go", "go", 'package main\nfunc main() {}\n', "go.entry.main", "cli m.go"),
]


@pytest.mark.parametrize(("case", "path", "language", "source", "rule_id", "construction"), SINKS,
                         ids=[c[0] for c in SINKS])
def test_sink_rules(case, path, language, source, rule_id, construction) -> None:
    sinks, _, _ = scan_file(path, language, source)
    assert (rule_id, construction) in {(s.rule_id, s.construction) for s in sinks}, sinks


@pytest.mark.parametrize(("case", "path", "language", "source"), NOT_SINKS,
                         ids=[c[0] for c in NOT_SINKS])
def test_lookalikes_are_not_sinks(case, path, language, source) -> None:
    assert scan_file(path, language, source)[0] == []


@pytest.mark.parametrize(("case", "path", "language", "source"), NOT_ACCESS_SINKS,
                         ids=[c[0] for c in NOT_ACCESS_SINKS])
def test_guarded_and_public_routes_are_not_access_sinks(case, path, language, source) -> None:
    assert [s.rule_id for s in scan_file(path, language, source)[0] if s.family == "access-control"] == []


@pytest.mark.parametrize(("case", "path", "language", "source", "rule_id", "label"), ENTRY_POINTS,
                         ids=[c[0] for c in ENTRY_POINTS])
def test_entry_rules(case, path, language, source, rule_id, label) -> None:
    _, found, _ = scan_file(path, language, source)
    assert (rule_id, label) in {(d.rule_id, d.label) for d in found}, found


# (case, path, language, source, rule id that must fire, the captured source expression text)
SOURCES = [
    ("py request.args", "m.py", "python",
     ("from flask import Flask, request\napp = Flask(__name__)\ndef f():\n"
     "    return request.args.get('q')\n"),
     "py.source.request-params", "request.args"),
    ("py os.environ", "m.py", "python", "import os\ndef f():\n    return os.environ['X']\n",
     "py.source.os-environ", "os.environ"),
    ("py sys.argv", "m.py", "python", "import sys\ndef f():\n    return sys.argv[1]\n",
     "py.source.sys-argv", "sys.argv"),
    ("py self.path", "m.py", "python",
     ("from http.server import BaseHTTPRequestHandler\n"
     "class H(BaseHTTPRequestHandler):\n    def do_GET(self):\n        return self.path\n"),
     "py.source.http-server-path", "self.path"),
    ("js req.query", "a.js", "javascript", "function f(req, res){ return req.query.id; }",
     "js.source.request-params", "req.query"),
    ("js process.env", "a.js", "javascript", "function f(){ return process.env.X; }",
     "js.source.process-env", "process.env"),
    ("js process.argv", "a.js", "javascript", "function f(){ return process.argv[1]; }",
     "js.source.process-argv", "process.argv"),
    ("py aiohttp match_info", "m.py", "python",
     "from aiohttp import web\nasync def h(request):\n    return request.match_info['id']\n",
     "py.source.aiohttp-request", "request.match_info"),
    ("py tornado get_argument", "m.py", "python",
     ("import tornado.web\nclass H(tornado.web.RequestHandler):\n    def get(self):\n"
     "        return self.get_argument('q')\n"),
     "py.source.tornado-arguments", "self.get_argument('q')"),
    ("js koa request body", "a.js", "javascript", "async function h(ctx){ return ctx.request.body; }",
     "js.source.koa-request", "ctx.request.body"),
    ("js req.param", "a.js", "javascript", "function h(req){ return req.param('id'); }",
     "js.source.express-request-accessors", "req.param('id')"),
    ("java spring RequestParam", "A.java", "java",
     _java('String f(@RequestParam("q") String q) { return q; }'),
     "java.source.spring-request-binding-args", '@RequestParam("q") String q'),
    ("java spring RequestBody", "A.java", "java", _java('String f(@RequestBody User u) { return u.n; }'),
     "java.source.spring-request-binding", "@RequestBody User u"),
    ("java getParameter", "A.java", "java",
     _java('String f(HttpServletRequest r) { return r.getParameter("q"); }'),
     "java.source.servlet-parameter", 'r.getParameter("q")'),
    ("go gin query", "m.go", "go", _GO + 'func h(c *gin.Context) { c.Query("q") }',
     "go.source.gin-request", 'c.Query("q")'),
    ("go net/http form", "m.go", "go", _GO + 'func h(w http.ResponseWriter, r *http.Request) { _ = r.Form }',
     "go.source.net-http-request", "r.Form"),
]


@pytest.mark.parametrize(("case", "path", "language", "source", "rule_id", "name"), SOURCES,
                         ids=[c[0] for c in SOURCES])
def test_source_rules(case, path, language, source, rule_id, name) -> None:
    _, _, sources = scan_file(path, language, source)
    assert (rule_id, name) in {(s.rule_id, s.name) for s in sources}, sources


# No fixture: a literal credential URL trips secret scanners.
UNTESTED_RULES = {"text.creds.userinfo-in-url"}


def test_every_shipped_rule_has_a_positive_case() -> None:
    """A rule no case fires is a rule that may silently never match (as conflicting predicates do)."""
    exercised = ({c[4] for c in SINKS} | {c[4] for c in ENTRY_POINTS} | {c[4] for c in SOURCES}
                 | {c[3] for c in TEXT_SINKS})
    shipped = {r.id for r in ruleset.load_rules()}
    assert UNTESTED_RULES <= shipped
    assert shipped - UNTESTED_RULES == exercised


def test_every_rule_compiles_for_every_grammar_it_serves() -> None:
    for grammar in ("python", "javascript", "typescript", "tsx", "java", "go"):
        assert ruleset.compiled(grammar)


def test_a_helper_method_is_not_an_entry_point() -> None:
    _, found, _ = scan_file("s.py", "python", "from http.server import BaseHTTPRequestHandler\n"
                            "class H(BaseHTTPRequestHandler):\n    def helper(self):\n        pass\n")
    assert found == []


@pytest.mark.parametrize(("yaml_text", "bucket", "message"), [
    (("rules:\n  - {id: x, kind: sink, family: sql, query: '(call) @call', cite: 'https://a', "
     "typo: 1}\n"), "sql", "unknown keys"),
    ("rules:\n  - {id: x, kind: sink, family: sql, cwe: CWE-89, query: '(call) @call'}\n", "sql",
     "cite are required"),
    ("rules:\n  - {id: x, kind: sink, family: nope, query: '(call) @call', cite: 'https://a'}\n",
     "nope", "unknown family"),
    (("rules:\n  - {id: x, kind: sink, family: sql, cwe: CWE-89, query: '(call) @call', "
     "cite: 'https://a'}\n"
     "  - {id: x, kind: sink, family: sql, cwe: CWE-89, query: '(call) @call', cite: 'https://a'}\n"),
     "sql", "duplicate rule ids"),
    ("rules:\n  - {id: x, kind: sink, family: sql, query: '(call) @call', cite: 'https://a'}\n",
     "sql", "must carry a valid cwe"),
    (("rules:\n  - {id: x, kind: sink, family: sql, cwe: CWE-89, query: '(call) @call', "
     "cite: 'https://a'}\n"), "command", "does not match its directory"),
])
def test_a_malformed_rule_file_fails_loudly(monkeypatch, yaml_text, bucket, message) -> None:
    monkeypatch.setattr(ruleset, "_rule_files", lambda: [("python", bucket, yaml_text)])
    ruleset.load_rules.cache_clear()
    try:
        with pytest.raises(ruleset.RulesetError, match=message):
            ruleset.load_rules()
    finally:
        ruleset.load_rules.cache_clear()


def test_every_sink_rule_cwe_is_a_mitre_weakness_not_a_category() -> None:
    weaknesses = {row[0] for row in fetch_reference("SELECT cwe_id FROM cwe_weaknesses", (), "weaknesses")}
    sink_cwes = {r.cwe for r in ruleset.load_rules() if r.kind == ruleset.KIND_SINK}
    assert sorted(sink_cwes - weaknesses) == []


def _index(files: dict[str, tuple[str, str]]) -> reach.CodeIndex:
    index = reach.CodeIndex()
    index.files = {path: text for path, (_, text) in files.items()}
    index.languages = {path: language for path, (language, _) in files.items()}
    return index


def test_tests_vendored_code_and_minified_bundles_are_not_scanned() -> None:
    shell = "import os\ndef f(c):\n    os.system(c)\n"
    index = _index({
        "app/run.py": ("python", shell),
        "app/tests/test_run.py": ("python", shell),
        "node_modules/x/index.js": ("javascript", "function f(u){ eval(u); }"),
        "static/app.min.js": ("javascript", "function f(u){ eval(u); }"),
        "static/bundle.js": ("javascript", "function f(u){ eval(u); }" + " " * 1200),
        "README.md": ("", shell),
    })
    sinks, _, _ = scan_sources(index)
    assert {s.path for s in sinks} == {"app/run.py"}


def _route_rules(files: dict[str, tuple[str, str]]) -> set[str]:
    sinks, _, _ = scan_sources(_index(files))
    return {s.rule_id for s in sinks}


def test_a_repo_wide_control_turns_off_its_absence_rule() -> None:
    routes = ("javascript", "const session = require('express-session');\napp.post('/pay', h);\n")
    assert "js.csrf.unprotected-route" in _route_rules({"routes.js": routes})
    guarded = {"routes.js": routes, "app.js": ("javascript", "app.use(csurf());\n")}
    assert "js.csrf.unprotected-route" not in _route_rules(guarded)


def test_a_commented_out_control_does_not_count_as_present() -> None:
    routes = ("javascript", "const session = require('express-session');\napp.post('/pay', h);\n")
    commented = {"routes.js": routes,
                 "app.js": ("javascript", "// app.use(csurf());\n/*\napp.use(csurf());\n*/\n")}
    assert "js.csrf.unprotected-route" in _route_rules(commented)


def test_django_tests_and_conftest_modules_are_not_scanned() -> None:
    secret = "PASSWORD = 'hunter2hunter2'\n"
    sinks, _, _ = scan_sources(_index({"app/tests.py": ("python", secret),
                                       "conftest.py": ("python", secret),
                                       "app/views.py": ("python", secret)}))
    assert {s.path for s in sinks} == {"app/views.py"}


def test_a_bannered_library_build_is_not_scanned() -> None:
    random = "function f(){ return Math.random(); }\n"
    sinks, _, _ = scan_sources(_index({
        "static/js/widget.js": ("javascript", "/*!\n * Widget v2.4.1\n * MIT License\n */\n" + random),
        "static/js/tiny.js": ("javascript", "/*! tiny 1.2 | (c) Example */\n" + random),
        "static/js/app.js": ("javascript", "/*\n * Copyright 2026 Example\n * Licensed under the Apache "
                             "License, Version 2.0\n */\n" + random),
        "public/lib/chart.js": ("javascript", random),
    }))
    assert {s.path for s in sinks} == {"static/js/app.js"}


def test_a_long_lined_script_is_treated_as_built_output() -> None:
    line = "function f(u){ eval(u); }" + " " * 400
    sinks, _, _ = scan_sources(_index({"static/app.js": ("javascript", line),
                                       "app/run.py": ("python", "def f(u):\n    eval(u)" + " " * 400)}))
    assert {s.path for s in sinks} == {"app/run.py"}


def test_the_post_form_rule_needs_a_django_app_that_handles_posts() -> None:
    form = ("", '<form method="post">\n<input name="a">\n</form>\n')
    view = "def v(request):\n    if request.method == 'POST':\n        save(request.POST)\n"
    flask_app = {"app/templates/f.html": form, "app/views.py": ("python", "import flask\n" + view)}
    assert "text.csrf.template-post-form-without-token" not in _route_rules(flask_app)
    django_app = {"app/templates/f.html": form,
                  "app/views.py": ("python", "from django.shortcuts import render\n" + view)}
    assert "text.csrf.template-post-form-without-token" in _route_rules(django_app)


def test_templates_and_dotfiles_are_scanned_by_text_rules(tmp_path) -> None:
    (tmp_path / "templates").mkdir()
    (tmp_path / "templates" / "c.html").write_text("<p>{{ body|safe }}</p>\n")
    (tmp_path / ".env").write_text("API_TOKEN=4f9a8b7c6d5e\n")
    index = reach.CodeIndex()
    index.files = {"templates/c.html": ""}
    load_sources(index, tmp_path)
    sinks, _, _ = scan_sources(index)
    assert {(s.path, s.rule_id) for s in sinks} == {
        ("templates/c.html", "text.template.safe-filter"), (".env", "text.secret.env-assignment")}


def test_one_long_embedded_string_does_not_hide_a_hand_written_file() -> None:
    body = "\n".join(["import os", 'PAGE = "' + "x" * 9800 + '"',
                      *[f"# line {i}" for i in range(80)],
                      "def f(c):", "    os.system(c)", ""])
    sinks, _, _ = scan_sources(_index({"app.py": ("python", body)}))
    assert [s.callee for s in sinks] == ["os.system"]


def _symbol(sym_id: str, name: str, path: str, start: int) -> reach.Symbol:
    return reach.Symbol(sym_id, name, path, start, start + 3, "")


def test_entry_points_resolve_by_name_by_class_view_and_by_callback_calls() -> None:
    index = reach.CodeIndex()
    index.symbols = {s.id: s for s in (
        _symbol("v", "user_view", "app/views.py", 3),
        _symbol("g", "get", "app/views.py", 12),
        _symbol("h", "lookup", "srv.js", 20),
        _symbol("other", "lookup", "elsewhere/lib.js", 1),
    )}
    index.class_names = {"C": "Login"}
    index.methods_of["C"] = {"get": "g"}
    raw = [RawEntryPoint("app/urls.py", 4, 4, "urls.py", "urls.py user_view", "r1",
                        name="user_view"),
           RawEntryPoint("app/urls.py", 5, 5, "urls.py", "urls.py Login", "r2", name="Login"),
           RawEntryPoint("srv.js", 3, 3, "http-route", "GET /u", "r3", called=("lookup",))]
    found = entry_points.resolve(index, raw)
    assert found.labels == {"v": "urls.py user_view", "g": "urls.py Login", "h": "GET /u"}
    assert [d.label for d in found.spans] == ["GET /u"]


def test_an_ambiguous_name_opens_nothing() -> None:
    index = reach.CodeIndex()
    index.symbols = {s.id: s for s in (_symbol("a", "index", "a/views.py", 1),
                                       _symbol("b", "index", "b/views.py", 1))}
    raw = [RawEntryPoint("c/urls.py", 2, 2, "urls.py", "urls.py index", "r", name="index")]
    assert entry_points.resolve(index, raw).labels == {}


# ── hostile input: no S0 pattern is quadratic ─────────────────────────────────

_REGEX_FIELDS = ("pattern", "unless", "file_requires", "file_lacks", "repo_requires", "repo_lacks",
                 "call_requires", "scope_requires", "scope_lacks")
_HOSTILE_BUDGET_S = 2.0


def _seconds(call) -> float:
    started = time.monotonic()
    call()
    return time.monotonic() - started


@pytest.mark.parametrize("call", [
    lambda: scan_text("templates/a.html", "<form method=post \n" * 3000),
    lambda: repo_disabled(["/*\n" * 30000]),
    lambda: reach._IMPORT_FROM.findall("\n" * 100_000),
    lambda: repo_disabled(["\n" * 100_000]),
], ids=["csrf-form", "unterminated-comment", "import-from", "csrf-repo-requires"])
def test_s0_patterns_stay_linear_on_hostile_input(call):
    assert _seconds(call) < _HOSTILE_BUDGET_S


@pytest.mark.parametrize("text", ["\n" * 100_000, " \n" * 50_000], ids=["newlines", "blank-lines"])
@pytest.mark.parametrize(("rule", "field"), [
    (rule, field) for rule in ruleset.load_rules() for field in _REGEX_FIELDS if getattr(rule, field)
], ids=lambda value: value.id if hasattr(value, "id") else value)
def test_no_rule_regex_is_quadratic_on_blank_lines(rule, field, text):
    regex = getattr(rule, field)
    assert _seconds(lambda: regex.search(text)) < _HOSTILE_BUDGET_S, f"{rule.id}.{field}"
