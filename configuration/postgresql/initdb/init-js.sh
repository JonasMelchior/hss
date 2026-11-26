#!/bin/bash
set -e

psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" <<-EOSQL
    create role hss_user with login password '$HSS_DB_PASSWORD';
    create database hss with owner hss_user;
EOSQL

