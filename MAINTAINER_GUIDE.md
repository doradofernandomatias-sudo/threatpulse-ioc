# Guía de mantenimiento

## Instalar y comprobar

No hace falta un servidor ni una cuenta paga. Instalá Python 3.11 o posterior, abrí una
terminal en el repositorio y ejecutá:

```sh
python -m venv .venv
source .venv/bin/activate
python -m pip install -e ".[dev]"
threatpulse --help
```

En PowerShell, reemplazá la segunda línea por `.venv\Scripts\Activate.ps1`. En Windows
también podés usar `py -3.11` en lugar de `python` para crear el entorno.

## Actualizar las fuentes

1. Ejecutá `threatpulse update`. Si una fuente sigue vigente, el comando la omite.
2. Mirá la columna de estado. Si una descarga falla, se conserva la última copia usable.
3. Ejecutá `threatpulse check example.org --format json` y mirá `coverage`. Una fuente
   ausente o vencida no permite concluir que el indicador es seguro.

La caché vive en `~/.cache/threatpulse/`, salvo que definas `THREATPULSE_CACHE_DIR`. Con
Docker, reutilizá el volumen del README. No publiques el contenido de esa carpeta.

## Reemplazar una fuente

1. Confirmá en la documentación del proveedor que el endpoint es oficial, gratuito, no
   requiere clave y permite el acceso automatizado. Revisá sus límites y condiciones.
2. Probá el endpoint directamente sin credenciales; no abras las URLs que devuelve.
3. En `src/threatpulse/sources/__init__.py` actualizá el conector (URL, TTL, parser y nivel
   de confianza). Si cambia el esquema de una fuente, usá una clave de caché nueva para
   no confundir snapshots viejos con el formato nuevo.
4. Actualizá la tabla del README y agregá una muestra chica y no ejecutable en
   `tests/fixtures/`. No copies un feed completo.
5. Corré las comprobaciones y abrí un PR. Probá además `threatpulse update` con una caché
   nueva para confirmar que el cambio funciona contra el origen real.

## Pruebas y PR de Dependabot

```sh
ruff check .
ruff format --check .
pytest
```

Las pruebas no acceden a Internet. Para cada PR de Dependabot, leé las notas de la versión,
revisá el diff y esperá a que pasen lint, tests, Docker, Gitleaks y CodeQL en GitHub. Si
una actualización rompe algo, no la mezcles hasta entender el cambio.

## Si algo falla

| Síntoma | Qué revisar |
| --- | --- |
| `threatpulse` no se encuentra | Activá `.venv` y repetí la instalación. |
| La fuente devuelve 403, 404 o 429 | Revisá el estado, la URL y las condiciones oficiales. No intentes eludir límites ni agregues claves. |
| Una fuente figura como `stale` | Repetí `update` más tarde. Si la copia se corrompió, quitá solo la carpeta de esa fuente y volvé a descargar. |
| `check` muestra `no data` | Verificá la cobertura y corré `update` si faltan fuentes. No es un veredicto de seguridad. |
| CodeQL o Gitleaks falla en GitHub | Abrí el detalle de la comprobación; distinguí un hallazgo de un error de permisos o de configuración. No publiques secretos de un log. |
