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

"""Every shipped rule is a generic family: public citations, generic paths."""
from __future__ import annotations

import re
from urllib.parse import urlparse

import pytest
import yaml

from vvaharness.codegraph.security import engine, enricher, ruleset

APP_DERIVED = ("account_type", "accounttype", "account_?type", "set_trace_callback")

DOC_HOSTS = frozenset({
    "cheatsheetseries.owasp.org", "owasp.org", "cwe.mitre.org", "developer.mozilla.org",
    "docs.python.org", "peps.python.org", "docs.djangoproject.com", "www.django-rest-framework.org",
    "flask.palletsprojects.com", "jinja.palletsprojects.com", "click.palletsprojects.com",
    "flask-login.readthedocs.io", "flask-wtf.readthedocs.io", "fastapi.tiangolo.com",
    "docs.aiohttp.org", "www.tornadoweb.org", "docs.celeryq.dev", "docs.sqlalchemy.org",
    "pandas.pydata.org", "pyyaml.org", "jsonpickle.github.io", "lxml.de", "nodejs.org",
    "expressjs.com", "koajs.com", "docs.nestjs.com", "nextjs.org", "react.dev", "vuejs.org",
    "pugjs.org", "mozilla.github.io", "helmetjs.github.io", "node-postgres.com", "docs.oracle.com",
    "jakarta.ee", "docs.spring.io", "pkg.go.dev", "go.dev", "gin-gonic.com", "docs.aws.amazon.com",
    "github.com", "www.mongodb.com",
})

FRAMEWORK_REPOS = re.compile(r"^/(expressjs|libxmljs)/")

GENERIC_PATH_WORDS = frozenset({
    "py", "js", "jsx", "ts", "tsx", "mjs", "cjs", "java", "go", "rb", "php", "json", "ya", "ml",
    "toml", "ini", "cfg", "conf", "properties", "xml", "html", "txt", "jinja", "jinja2", "j2",
    "njk", "swig", "twig", "tpl", "liquid", "ejs", "hbs", "handlebars", "mustache", "pug", "jade",
    "vue", "svelte", "erb", "jsp", "jspx", "cshtml", "django", "pem", "key", "p8", "env",
    "example", "sample", "template", "dist", "defaults", "htaccess", "Dockerfile",
    "docker-compose", "id_", "rsa", "dsa", "ecdsa", "ed25519", "settings", "urls", "views",
    "templates", "app", "pages", "api", "route",
    "tests", "__tests__", "spec", "testdata", "node_modules", "bower_components", "vendor",
    "vendors", "third_party", "build", "static", "public", "assets", "lib", "libs", "src", "test",
    "test_", "_test", "min", "bundle", "sx", "conftest", "frontend", "client", "webapp", "www",
    "seeds", "seeders", "seeding", "fixtures", "factories", "mocks", "demo", "data",
    "migrations", "seeder", "seed", "db", "populate", "management", "commands", "load", "generate",
    "s", "_tests",
})


def _rule_entries() -> list[tuple[str, dict]]:
    """``(file label, raw rule mapping)`` for every rule in every shipped rule file."""
    out = []
    for language, bucket, raw in ruleset._rule_files():
        for entry in (yaml.safe_load(raw) or {}).get("rules") or []:
            out.append((f"{bucket}/{language}.yaml:{entry.get('id', '?')}", entry))
    return out


@pytest.mark.parametrize(("language", "bucket", "raw"), ruleset._rule_files(),
                         ids=[f"{b}/{lang}" for lang, b, _ in ruleset._rule_files()])
def test_no_rule_keys_on_an_identifier_taken_from_one_app(language, bucket, raw) -> None:
    lowered = raw.lower()
    assert [name for name in APP_DERIVED if name in lowered] == []


def test_every_rule_cites_public_documentation() -> None:
    bad = []
    for where, entry in _rule_entries():
        url = urlparse(str(entry.get("cite") or ""))
        framework = url.netloc != "github.com" or bool(FRAMEWORK_REPOS.match(url.path))
        if url.scheme != "https" or url.netloc not in DOC_HOSTS or not framework:
            bad.append((where, entry.get("cite")))
    assert bad == []


def _path_words(pattern: str) -> set[str]:
    """The literal words a path regex spells, regex escapes and classes removed."""
    stripped = re.sub(r"\\[A-Za-z]|\[[^\]]*\]|\(\?[a-zA-Z]+\)|\(\?[:!=<]+", " ", pattern)
    return set(re.findall(r"[A-Za-z_][A-Za-z0-9_-]*", stripped))


def test_no_path_pattern_names_an_application_file() -> None:
    patterns = [(where, str(entry["path_requires"])) for where, entry in _rule_entries()
                if entry.get("path_requires")]
    patterns.append(("enricher._SKIPPED_PATHS", enricher._SKIPPED_PATHS.pattern))
    patterns.append(("engine._SEED_DATA_PATH", engine._SEED_DATA_PATH.pattern))
    unknown = {where: sorted(_path_words(p) - GENERIC_PATH_WORDS) for where, p in patterns}
    assert {w: words for w, words in unknown.items() if words} == {}


def test_the_path_check_flags_an_application_file() -> None:
    assert _path_words(r"(^|/)routes/main\.js$") - GENERIC_PATH_WORDS == {"routes", "main"}
