# Portafolio de proyectos · ESPOL

Compila el portafolio desde la raíz del repositorio con XeLaTeX y `latexmk`.

```bash
make -C latex/portafolio-om
```

El PDF queda en `latex/portafolio-om/Portafolio.pdf`. Los archivos auxiliares se escriben en `.build/`. La compilación usa las fuentes Arial de la carpeta `latex/` y los paquetes `fontspec`, `geometry`, `graphicx`, `xcolor`, `tikz`, `hyperref` y `qrcode`.

- `perfil.tex` contiene los datos de portada, el perfil y el stack técnico.
- `proyectos.tex` contiene las fichas en el orden del índice. Al agregar, quitar o mover una ficha, la compilación actualiza el índice, su enlace y la numeración.
- `recursos/` contiene el logotipo de la plantilla ESPOL, el retrato de GitHub, las capturas del proyecto HotelApp, la fotografía de Ping Point y los esquemas para las fichas.
- Los iconos vectoriales de la portada provienen de [Bootstrap Icons 1.13.1](https://github.com/twbs/icons/tree/v1.13.1) y se distribuyen con su [licencia MIT](recursos/iconos/LICENSE).

El diseño y la estructura siguen la plantilla y el instructivo de ESPOL que están en `docs/`. Las fichas enlazan a los repositorios públicos y a las principales evidencias, incluidas las contribuciones individuales.
