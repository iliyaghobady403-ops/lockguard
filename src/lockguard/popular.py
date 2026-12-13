"""Reference data: popular package names (typosquat targets), known-compromised releases, benign install scripts."""

NPM_POPULAR = set("""
react react-dom lodash express axios chalk commander debug moment request typescript webpack @babel/core vue next
jquery underscore async uuid dotenv yargs minimist glob rimraf mkdirp semver fs-extra body-parser cors mongoose mysql
mysql2 pg redis ioredis socket.io jsonwebtoken bcrypt bcryptjs nodemon eslint prettier jest mocha chai sinon ws cheerio
puppeteer playwright electron colors inquirer ora node-fetch cross-env cross-spawn classnames prop-types
styled-components tailwindcss postcss autoprefixer sass less vite rollup esbuild ts-node tslib rxjs zod yup joi dayjs
date-fns luxon ramda immer redux react-redux react-router react-router-dom graphql prisma @prisma/client sequelize
typeorm knex sqlite3 better-sqlite3 nanoid qs form-data multer helmet morgan winston pino passport stripe aws-sdk
firebase discord.js telegraf openai three d3 chart.js marked highlight.js uglify-js terser core-js babel-loader
css-loader style-loader html-webpack-plugin nodemailer crypto-js xml2js js-yaml yaml ejs pug handlebars mustache
shelljs execa chokidar concurrently husky lint-staged vitest supertest svelte nuxt gatsby koa fastify web3 ethers
bignumber.js sharp jimp http-proxy http-server serve open boxen figlet kleur picocolors path-to-regexp cookie-parser
express-session validator sanitize-html dompurify jsdom superagent got node-cron bull bullmq amqplib kafkajs mongodb
eventemitter3 lru-cache cookie body-parser serve-static mime mime-types iconv-lite safe-buffer string_decoder
readable-stream inherits once wrappy minimatch brace-expansion balanced-match ansi-styles ansi-regex strip-ansi
supports-color has-flag escape-string-regexp color-convert color-name wrap-ansi string-width emoji-regex
@types/node @types/react @angular/core @nestjs/core @vue/cli @sveltejs/kit @supabase/supabase-js @tanstack/react-query
""".split())

PYPI_POPULAR = set("""
requests numpy pandas urllib3 boto3 botocore setuptools six python-dateutil pyyaml certifi idna charset-normalizer
typing-extensions cryptography pip wheel attrs packaging jinja2 markupsafe click flask django fastapi uvicorn gunicorn
pydantic sqlalchemy psycopg2 psycopg2-binary pymysql redis celery scipy matplotlib seaborn scikit-learn tensorflow
torch torchvision keras transformers openai anthropic langchain pillow beautifulsoup4 lxml selenium scrapy pytest
coverage tox black flake8 pylint mypy isort httpx aiohttp websockets paramiko pyjwt bcrypt passlib python-dotenv
colorama tqdm rich typer docker kubernetes google-cloud-storage azure-storage-blob pyopenssl pycryptodome protobuf
grpcio jsonschema toml tomli markdown pygments openpyxl xlrd xlsxwriter pyarrow polars sympy networkx opencv-python
nltk spacy gensim statsmodels plotly dash streamlit gradio jupyter ipython notebook pymongo elasticsearch alembic
marshmallow werkzeug itsdangerous starlette pytz tzdata arrow pendulum simplejson ujson orjson msgpack pyserial pyzmq
twisted tornado gevent eventlet dnspython python-telegram-bot aiogram discord-py tweepy stripe sentry-sdk loguru
structlog pexpect psutil watchdog schedule apscheduler invoke fabric ansible pyinstaller cython numba jax xgboost
lightgbm catboost jellyfish huggingface-hub tokenizers safetensors accelerate datasets
""".split())

# Packages whose names are intentionally close to a popular one but are legitimate projects.
LEGIT_NEAR = {"preact", "mocha", "chai", "pino", "nuxt", "next", "vite", "vue", "ky", "got", "koa", "jsdom", "dayjs",
              "react-dnd", "redux", "ioredis", "node-fetch", "isomorphic-fetch", "cross-fetch", "uuidv4", "nanoid",
              "yargs-parser", "ws", "jose", "joi", "pug", "pg", "sass", "less", "ora", "chalk", "colorette",
              "requests-oauthlib", "requests-toolbelt", "httpx", "httpie", "flask-cors", "pytest-cov", "numpyro",
              "pandas-stubs", "types-requests", "pydantic-core", "torchaudio", "tensorboard", "keras-nlp", "sqlmodel",
              "boto", "aiobotocore", "black", "click", "rich", "typer", "attr", "cattrs", "ujson", "orjson", "py",
              "redis-py", "pymysql", "mysqlclient", "lxml-stubs", "tox", "nox", "yarl", "trio"}

# name -> set of exact versions ("*" = every version is malicious). Public advisories only.
COMPROMISED = {
    ("npm", "event-stream"): {"3.3.6"},
    ("npm", "flatmap-stream"): {"*"},
    ("npm", "ua-parser-js"): {"0.7.29", "0.8.0", "1.0.0"},
    ("npm", "coa"): {"2.0.3", "2.0.4", "2.1.1", "2.1.3", "3.0.1", "3.1.3"},
    ("npm", "rc"): {"1.2.9", "1.3.9", "2.3.9"},
    ("npm", "colors"): {"1.4.1", "1.4.2", "1.4.44-liberty-2"},
    ("npm", "faker"): {"6.6.6"},
    ("npm", "node-ipc"): {"10.1.1", "10.1.2", "10.1.3"},
    ("npm", "eslint-scope"): {"3.7.2"},
    ("npm", "@solana/web3.js"): {"1.95.6", "1.95.7"},
    ("npm", "crossenv"): {"*"},
    ("npm", "peacenotwar"): {"*"},
    ("npm", "chalk"): {"5.6.1"},
    ("npm", "debug"): {"4.4.2"},
    ("npm", "ansi-styles"): {"6.2.2"},
    ("npm", "ansi-regex"): {"6.2.1"},
    ("npm", "strip-ansi"): {"7.1.1"},
    ("npm", "supports-color"): {"10.2.1"},
    ("npm", "wrap-ansi"): {"9.0.1"},
    ("npm", "color-convert"): {"3.1.1"},
    ("npm", "color-name"): {"2.0.1"},
    ("npm", "slice-ansi"): {"7.1.1"},
    ("npm", "nx"): {"20.9.0", "20.10.0", "20.11.0", "20.12.0", "21.5.0", "21.6.0", "21.7.0", "21.8.0"},
    ("pypi", "jeilyfish"): {"*"},
    ("pypi", "python3-dateutil"): {"*"},
}

# Dependencies that legitimately run install scripts (native builds / binary download).
BENIGN_INSTALL = {"esbuild", "sharp", "bcrypt", "fsevents", "core-js", "core-js-pure", "puppeteer", "husky",
                  "protobufjs", "msgpackr-extract", "@swc/core", "canvas", "sqlite3", "better-sqlite3", "nodemon",
                  "electron", "cypress", "deasync", "re2", "utf-8-validate", "bufferutil", "cpu-features", "ssh2",
                  "@parcel/watcher", "unrs-resolver", "es5-ext", "node-sass", "lmdb", "@prisma/engines", "prisma",
                  "@prisma/client", "playwright", "workerd", "keytar", "argon2", "node-pty", "leveldown",
                  "@sentry/cli", "@biomejs/biome", "@tailwindcss/oxide", "spawn-sync", "nice-napi"}
