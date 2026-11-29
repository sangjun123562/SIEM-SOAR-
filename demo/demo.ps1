# 발표용 시연 모드 전환
#   .\demo\demo.ps1 seed   가상 데이터를 새로 만들고 시연 모드로 켠다 (soc_demo 만 지우고 다시 만듦)
#   .\demo\demo.ps1 on     시연 모드
#   .\demo\demo.ps1 off    실제 모드
param([Parameter(Mandatory)][ValidateSet('seed','on','off')][string]$Mode)
$ErrorActionPreference = 'Continue'
$root = Split-Path $PSScriptRoot -Parent
Set-Location $root
function Assert-Ok($what) { if ($LASTEXITCODE -ne 0) { throw "$what 실패 (코드 $LASTEXITCODE)" } }

if ($Mode -eq 'off') {
  docker compose -f docker-compose.soc.yml --profile live up -d soc-dashboard
  Assert-Ok '실제 모드 전환'
  '실제 모드: http://127.0.0.1:8050'
  return
}

# .env 의 접속 문자열에서 DB 이름만 바꾼다. 값은 화면에 출력하지 않는다.
$line = Get-Content .env | Where-Object { $_ -match '^SOC_DB_DSN=' } | Select-Object -First 1
if (-not $line) { throw '.env 에 SOC_DB_DSN 이 없습니다.' }
$dsn = $line.Substring('SOC_DB_DSN='.Length).Trim().Trim('"').Trim("'")
$demo = $dsn -replace '(?<=/|dbname=)soc_db(?=$|[?\s])', 'soc_demo'
if ($demo -eq $dsn) { throw '접속 문자열에서 soc_db 를 찾지 못했습니다.' }
$env:SOC_DEMO_DB_DSN = $demo
$compose = @('compose','-f','docker-compose.soc.yml','-f','docker-compose.demo.yml','--profile','live')

if ($Mode -eq 'seed') {
  docker @compose stop soc-dashboard
  docker exec capstone-soc-postgres psql -U soc_admin -d postgres -v ON_ERROR_STOP=1 -c 'DROP DATABASE IF EXISTS soc_demo WITH (FORCE)' -c 'CREATE DATABASE soc_demo'
  Assert-Ok '시연 DB 만들기'
  foreach ($file in '001_schema.sql','002_review_audit.sql') {
    docker exec capstone-soc-postgres psql -U soc_admin -d soc_demo -v ON_ERROR_STOP=1 -q -f "/docker-entrypoint-initdb.d/$file"
    Assert-Ok "표 만들기 $file"
  }
  docker @compose build soc-dashboard
  Assert-Ok '이미지 빌드'
  docker @compose run --rm --no-deps -v "${root}\demo:/demo:ro" -e PYTHONPATH=/app/src soc-dashboard python /demo/seed_demo.py
  Assert-Ok '가상 데이터 생성'
}
docker @compose up -d --build soc-dashboard
Assert-Ok '시연 모드 전환'
'시연 모드(가상 데이터): http://127.0.0.1:8050'
