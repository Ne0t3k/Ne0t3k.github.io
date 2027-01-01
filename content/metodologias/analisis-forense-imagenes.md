---
title: "Metodología de mejora y examen forense de imágenes"
cover: "/images/metodologias/analisis-forense-imagenes/cover.png"
date: 2026-12-29
draft: true
tags: ["forense", "imagen", "ImageJ", "FFT", "documentoscopia"]
categories: ["metodologias"]
summary: "Metodología para reducir desenfoque de movimiento, eliminar tramas periódicas con FFT, detectar zonas clonadas y corregir perspectiva en imágenes mediante ImageJ."
---

## Introducción

Una imagen obtenida en condiciones reales rara vez está lista para su análisis
directo. Puede presentar desenfoque por movimiento, interferencias periódicas,
manipulaciones internas o distorsiones geométricas que impiden extraer la
información relevante: una matrícula, una huella dactilar o una firma.

La mejora y el examen de imágenes deben tratarse como una fase propia del
análisis, con un procedimiento definido, parámetros documentados y resultados
verificables. El objetivo no es "que se vea mejor", sino responder de forma
fiable a preguntas como:

- ¿El problema es de enfoque, de interferencia, de manipulación o de geometría?
- ¿Qué técnica es la adecuada para ese tipo de degradación?
- ¿Qué parámetros se han aplicado y con qué valores?
- ¿El resultado es reproducible y queda documentado?
- ¿Qué limitaciones quedan tras el procesado?

Esta metodología reúne cuatro procedimientos realizados con ImageJ sobre
material de laboratorio: reducción del desenfoque de movimiento mediante
deconvolución de Wiener, eliminación de tramas periódicas en el dominio de la
frecuencia mediante la Transformada Rápida de Fourier (FFT), búsqueda estadística de zonas clonadas y corrección de perspectiva
mediante homografía.

## Alcance

Esta metodología cubre:

- Reducción del desenfoque de movimiento (Motion Deblur).
- Eliminación de frecuencias periódicas mediante la Transformada Rápida de Fourier (FFT) y máscaras binarias.
- Ajuste de contraste con Window/Level (W&L).
- Detección de zonas clonadas mediante comparación estadística de regiones.
- Corrección de perspectiva con selección de cuatro puntos y homografía.
- Documentación de parámetros, resultados y limitaciones de cada ejercicio.

## 1. Reducción del desenfoque de movimiento

### 1.1. Objetivo

Reducir el desenfoque causado por objetos que se mueven rápido durante el
proceso de adquisición de la imagen.

### 1.2. Fundamento

El desenfoque de movimiento se produce cuando la escena se desplaza durante el
tiempo de exposición. El resultado es que cada punto de la imagen se "estira"
en la dirección del movimiento.

El algoritmo empleado se basa en la deconvolución de Wiener. Utiliza como
función de dispersión de puntos (PSF) una línea de una longitud en píxeles
("Shift") y con un cierto ángulo en grados. O lo que es lo mismo: usando la
información de la línea (PSF) indicada se puede medir la dirección de ese
movimiento y, por ende, deshacerlo.

### 1.3. Procedimiento

1. Abrir la imagen de partida en ImageJ.
2. Aplicar el filtro Motion Deblur con los parámetros de la tabla siguiente. [ImageJ — Plugin Motion Deblur](https://iplab.dmi.unict.it/legacy/imagej/Plugins/Forensics/MotionDeblurComplete/MotionDeblur.html)
3. Ajustar el contraste con la herramienta W&L (Window/Level).
4. Comparar el resultado con la imagen original.

![Imagen de partida con desenfoque de movimiento](/images/metodologias/analisis-forense-imagenes/01-desenfoque-original.png)

### 1.4. Parámetros

Parámetros del filtro Motion Deblur:

| Parámetro | Valor | Significado |
|---|---|---|
| Shift | 43,27817 | Longitud del desenfoque en píxeles |
| Angle | 40,31410 | Ángulo de desenfoque medido desde el eje horizontal, en grados |
| SNR | 0,01000 | Relación señal-ruido para compensar |

Ajuste de contraste con W&L:

| Parámetro | Valor | Significado |
|---|---|---|
| Window | 140055.38 | Valores de intensidad del píxel con máximo contraste |
| Level | 57718.62 | Valor central del rango de intensidades en la escala de grises |

![Ventana de Motion Deblur y ajuste W&L en ImageJ](/images/metodologias/analisis-forense-imagenes/02-desenfoque-parametros.png)

### 1.5. Resultado

Tras todo el procesado de la imagen, la matrícula del vehículo queda
completamente visible: 4263 BMJ.

![Resultado de la eliminación del movimiento](/images/metodologias/analisis-forense-imagenes/03-desenfoque-eliminado.png)

![Comparativa antes y después de la eliminación del movimiento](/images/metodologias/analisis-forense-imagenes/04-desenfoque-comparativa.png)

## 2. Eliminación de frecuencias

### 2.1. Objetivo

Eliminar la trama periódica o interferencia de la imagen mediante enmascarado
de componentes en el dominio de la frecuencia, utilizando la Transformada
Rápida de Fourier (FFT).

### 2.2. Fundamento

Se denomina "trama" a una alteración del nivel de luminosidad de la imagen que
sigue un patrón periódico repetitivo y afecta a toda su superficie. Es muy
habitual encontrar este tipo de tramas cuando se escanean fotografías antiguas
en papel.

En el dominio de la frecuencia, el contenido de la imagen y el de la trama se
separan: la trama aparece concentrada en frecuencias concretas, lo que permite
eliminarla sin destruir el resto de la información.

### 2.3. Procedimiento

1. Transformar la imagen mediante FFT. Se genera un espectro donde las
   frecuencias espaciales se distribuyen desde el centro (bajas frecuencias)
   hacia los bordes (altas frecuencias).
2. Localizar los picos simétricos del espectro. Los patrones periódicos
   aparecen como esos picos.
3. Crear una máscara binaria donde las zonas negras eliminan las frecuencias
   específicas (picos de ruido).
4. Aplicar el filtro al espectro FFT y ejecutar la transformada inversa para
   recuperar la imagen modificada en el dominio espacial.
5. Repetir el proceso si queda interferencia. Si a la imagen corregida se le
   aplica de nuevo la FFT, las frecuencias corregidas aparecen oscurecidas por
   la máscara binaria. Esto permite refinar la máscara y seguir eliminando la
   trama restante.
6. Ajustar los parámetros W&L para ajustar el contraste y visualizar la huella
   dactilar.

![Imagen de partida con trama periódica](/images/metodologias/analisis-forense-imagenes/05-fft-trama-periódica.png)

![Espectro FFT con los picos de la trama y máscara binaria](/images/metodologias/analisis-forense-imagenes/06-fft-espectro-mascara.png)

![Imagen recuperada tras la FFT inversa](/images/metodologias/analisis-forense-imagenes/07-fft-resultado.png)

### 2.4. Parámetros

Ajuste W&L tras el procesado FFT:

| Parámetro | Valor |
|---|---|
| Level | 172 |
| Window | 165 |

### 2.5. Resultado y limitaciones

Se obtiene la imagen sin trama, o al menos con mucha menos interferencia. Como
se aprecia en los bordes de la imagen corregida, aún permanece algo de
interferencia residual.

![Ajuste W&L y huella dactilar visible tras el procesado](/images/metodologias/analisis-forense-imagenes/08-fft-wl-huella.png)

## 3. Búsqueda de zonas clonadas

### 3.1. Objetivo

Descubrir duplicados dentro de la imagen. Esta técnica es muy útil para la
documentoscopía, ya que en la falsificación documental es común copiar y pegar
fragmentos (firmas, sellos, etc.). Puede funcionar en cualquier tipo de imagen
o documento escaneado.

### 3.2. Fundamento

El objetivo es identificar regiones similares midiendo parámetros geométricos
y de textura para cada fragmento. Dos regiones copiadas presentan valores
idénticos o casi idénticos en todas las medidas, algo estadísticamente
improbable en regiones independientes de un documento real.

### 3.3. Procedimiento

1. Abrir la imagen de análisis en ImageJ.
2. Hacemos uso del Análisis de partículas. [ImageJ — Análisis de partículas](https://imagej.net/imaging/particle-analysis)
3. Obtenemos para cada región los valores de media de intensidad, circularidad,
   relación de aspecto (AR), redondez (Round) y solidez (Solidity).
4. Comparamos las regiones con las tolerancias por defecto.
5. Revisamos el log y la tabla de resultados para localizar ítems idénticos.

![Imagen original sometida al análisis de zonas clonadas](/images/metodologias/analisis-forense-imagenes/09-clon-original.png)

![Imagen sometida al análisis de partículas](/images/metodologias/analisis-forense-imagenes/10-análisis-partículas.png)

### 3.4. Resultado

Una vez divididas y comparadas las regiones, el análisis con tolerancias por
defecto (0% en Mean, Circ., AR, Round y Solidity) encuentra un ítem idéntico
en las mediciones: las regiones 72 y 76.

Extracto de la tabla de resultados:

| Región | Mean | Circ. | AR | Round | Solidity |
|---|---:|---:|---:|---:|---:|
| 72 | 95.07 | 0.45 | 2.86 | 0.35 | 0.76 |
| 73 | 96.01 | 0.14 | 2.13 | 0.47 | 0.69 |
| 74 | 98.45 | 0.11 | 3.93 | 0.25 | 0.61 |
| 75 | 94.71 | 0.08 | 2.55 | 0.39 | 0.53 |
| 76 | 95.07 | 0.45 | 2.86 | 0.35 | 0.76 |
| 77 | 94.20 | 0.08 | 2.60 | 0.38 | 0.47 |
| 78 | 114.13 | 0.97 | 1.27 | 0.79 | 0.93 |

Todos los valores de las regiones 72 y 76 coinciden: media de intensidad,
circularidad, relación de aspecto, redondez y solidez. Las zonas duplicadas
quedan claramente identificadas.

![Imagen sometida al análisis de partículas](/images/metodologias/analisis-forense-imagenes/11-tabla-resultados.png)

Este análisis estadístico detecta copias exactas o casi exactas, revelando así
falsificaciones o manipulaciones.

![Regiones 72 y 76 identificadas como idénticas](/images/metodologias/analisis-forense-imagenes/12-clon-resultado.png)

## 4. Corrección de perspectiva

### 4.1. Objetivo

Corregir la perspectiva de una imagen para recuperar la geometría original de
objetos distorsionados, como matrículas de vehículos captadas en ángulos
oblicuos. Al corregir la perspectiva se facilita la lectura visual y el
procesamiento de la información, y se eliminan las ambigüedades causadas por
el ángulo de toma.

### 4.2. Fundamento

La corrección se basa en una matriz de homografía: una transformación que
relaciona los puntos de un plano visto en perspectiva con su posición si se
hubiera fotografiado desde una posición perpendicular. La matriz se calcula a
partir de las coordenadas de cuatro puntos del objeto.

Para este ejercicio se ha desarrollado un plugin propio de ImageJ,
`PerspectiveCorrector`, que frontaliza un objeto marcado con un cuadrilátero
de cuatro esquinas móviles mediante una homografía con interpolación
bilineal. El código completo está disponible en el anexo de esta metodología.

El plugin se comporta de la siguiente forma:

- Si no hay ninguna selección, crea un cuadrilátero por defecto con un margen
  del 10% sobre cada borde de la imagen.
- Ordena automáticamente las esquinas (superior izquierda, superior derecha,
  inferior derecha, inferior izquierda), de modo que el usuario puede marcar
  los puntos en cualquier orden.
- Calcula el tamaño de salida de forma automática a partir de la media de los
  lados del cuadrilátero, aunque permite fijar ancho y alto manualmente.
- Muestra una vista previa no bloqueante que se actualiza al mover las
  esquinas.
- Resuelve la homografía resolviendo el sistema de ocho ecuaciones por
  eliminación gaussiana con pivote parcial.
- Genera la imagen de salida por mapeo inverso: para cada píxel de la imagen
  corregida busca su coordenada en la imagen original y toma su valor con
  interpolación bilineal. Funciona con imágenes en escala de grises y en
  color.

### 4.3. Procedimiento

1. Abrir la imagen de partida en ImageJ.
2. Compilar y ejecutar el plugin con **Plugins > Compile and Run >
   PerspectiveCorrector.java**.
3. Arrastrar las cuatro esquinas del cuadrilátero sobre los vértices del
   objeto que se desea corregir, ajustándolos con precisión.
4. Observar la vista previa mientras se ajustan los puntos. Dejar marcado
   "Tamaño automático" salvo que se quiera fijar una resolución de salida
   concreta.
5. Aceptar el diálogo. El plugin genera una nueva imagen con el sufijo
   `_frontal`, donde el área seleccionada aparece "frontalizada", es decir,
   como si se hubiera fotografiado desde una posición perpendicular al plano
   del objeto.

![Selección interactiva de las cuatro esquinas del objeto](/images/metodologias/analisis-forense-imagenes/13-perspectiva-puntos.png)

### 4.4. Resultado

Una vez corregida la perspectiva, el objeto queda frontalizado y se eliminan
las ambigüedades causadas por los ángulos de toma.

![Imagen con la perspectiva corregida](/images/metodologias/analisis-forense-imagenes/14-perspectiva-resultado.png)

## Anexo: PerspectiveCorrector.java

Plugin propio de ImageJ que Frontaliza un objeto
marcado con un cuadrilátero de cuatro esquinas móviles mediante una
homografía con interpolación bilineal.

Uso: **Plugins > Compile and Run > PerspectiveCorrector.java**

\`\`\`java
import ij.IJ;
import ij.ImagePlus;
import ij.gui.DialogListener;
import ij.gui.GenericDialog;
import ij.gui.NonBlockingGenericDialog;
import ij.gui.PolygonRoi;
import ij.gui.Roi;
import ij.plugin.PlugIn;
import ij.process.ColorProcessor;
import ij.process.FloatPolygon;
import ij.process.ImageProcessor;

import java.awt.AWTEvent;

/**
 * PerspectiveCorrector
 * Frontaliza un objeto marcado con un cuadrilatero (4 esquinas moviles)
 * mediante una homografia con interpolacion bilineal.
 * Uso: Plugins > Compile and Run > PerspectiveCorrector.java
 */
public class PerspectiveCorrector implements PlugIn, DialogListener {

    private ImagePlus src;
    private ImagePlus preview;
    private int outW, outH;
    private boolean autoSize = true;

    @Override
    public void run(String arg) {
        src = IJ.getImage();
        if (src == null) return;

        Roi roi = src.getRoi();
        if (roi == null || roi.getType() != Roi.POLYGON
                || roi.getFloatPolygon().npoints != 4) {
            int w = src.getWidth(), h = src.getHeight();
            float mx = w * 0.1f, my = h * 0.1f;
            float[] xs = { mx, w - mx, w - mx, mx };
            float[] ys = { my, my, h - my, h - my };
            src.setRoi(new PolygonRoi(xs, ys, 4, Roi.POLYGON));
        }

        double[][] q = orderedCorners(src.getRoi().getFloatPolygon());
        int[] size = autoDimensions(q);
        outW = size[0];
        outH = size[1];

        NonBlockingGenericDialog gd = new NonBlockingGenericDialog("Corrector de perspectiva");
        gd.addMessage("Mueve las esquinas del cuadrilatero sobre la imagen\n"
                + "y marca 'Actualizar vista previa' para ver el resultado.");
        gd.addCheckbox("Tamano automatico", true);
        gd.addNumericField("Ancho (px)", outW, 0);
        gd.addNumericField("Alto (px)", outH, 0);
        gd.addCheckbox("Actualizar vista previa", true);
        gd.addDialogListener(this);
        dialogItemChanged(gd, null);
        gd.showDialog();

        if (gd.wasCanceled()) {
            if (preview != null) preview.close();
            return;
        }

        dialogItemChanged(gd, null);
        ImagePlus result = warp(src, orderedCorners(src.getRoi().getFloatPolygon()), outW, outH);
        result.setTitle(stripExt(src.getTitle()) + "_frontal");
        if (preview != null) preview.close();
        result.show();
    }

    @Override
    public boolean dialogItemChanged(GenericDialog gd, AWTEvent e) {
        autoSize = gd.getNextBoolean();
        double w = gd.getNextNumber();
        double h = gd.getNextNumber();
        boolean update = gd.getNextBoolean();
        if (gd.invalidNumber()) return false;

        Roi roi = src.getRoi();
        if (roi == null || roi.getFloatPolygon().npoints != 4) return false;
        double[][] q = orderedCorners(roi.getFloatPolygon());

        if (autoSize) {
            int[] s = autoDimensions(q);
            outW = s[0];
            outH = s[1];
        } else {
            outW = Math.max(2, (int) w);
            outH = Math.max(2, (int) h);
        }

        if (update) {
            ImagePlus out = warp(src, q, outW, outH);
            if (preview == null || preview.getWindow() == null) {
                preview = out;
                preview.setTitle("Vista previa");
                preview.show();
            } else {
                preview.setProcessor(out.getProcessor());
                preview.setTitle("Vista previa");
            }
        }
        return true;
    }

    /** Ordena las esquinas: superior-izq, superior-der, inferior-der, inferior-izq. */
    private static double[][] orderedCorners(FloatPolygon p) {
        double[][] pts = new double[4][2];
        for (int i = 0; i < 4; i++) {
            pts[i][0] = p.xpoints[i];
            pts[i][1] = p.ypoints[i];
        }
        double[][] r = new double[4][];
        double minSum = Double.MAX_VALUE, maxSum = -Double.MAX_VALUE;
        double minDif = Double.MAX_VALUE, maxDif = -Double.MAX_VALUE;
        for (double[] pt : pts) {
            double s = pt[0] + pt[1];
            double d = pt[0] - pt[1];
            if (s < minSum) { minSum = s; r[0] = pt; }
            if (s > maxSum) { maxSum = s; r[2] = pt; }
            if (d > maxDif) { maxDif = d; r[1] = pt; }
            if (d < minDif) { minDif = d; r[3] = pt; }
        }
        for (double[] pt : r) if (pt == null) return pts;
        return r;
    }

    private static int[] autoDimensions(double[][] q) {
        double top = dist(q[0], q[1]), bottom = dist(q[3], q[2]);
        double left = dist(q[0], q[3]), right = dist(q[1], q[2]);
        int w = (int) Math.round((top + bottom) / 2.0);
        int h = (int) Math.round((left + right) / 2.0);
        return new int[] { Math.max(2, w), Math.max(2, h) };
    }

    private static double dist(double[] a, double[] b) {
        return Math.hypot(a[0] - b[0], a[1] - b[1]);
    }

    /**
     * Calcula los coeficientes de la homografia que lleva el rectangulo
     * de salida (u,v) al cuadrilatero de origen (x,y):
     * x = (a u + b v + c) / (g u + h v + 1)
     * y = (d u + e v + f) / (g u + h v + 1)
     */
    private static double[] homography(double[][] q, int w, int h) {
        double[][] dst = { { 0, 0 }, { w - 1, 0 }, { w - 1, h - 1 }, { 0, h - 1 } };
        double[][] A = new double[8][9];
        for (int i = 0; i < 4; i++) {
            double u = dst[i][0], v = dst[i][1];
            double x = q[i][0], y = q[i][1];
            A[2 * i] = new double[] { u, v, 1, 0, 0, 0, -u * x, -v * x, x };
            A[2 * i + 1] = new double[] { 0, 0, 0, u, v, 1, -u * y, -v * y, y };
        }
        return solve(A);
    }

    /** Eliminacion gaussiana con pivote parcial sobre una matriz aumentada 8x9. */
    private static double[] solve(double[][] A) {
        int n = 8;
        for (int c = 0; c < n; c++) {
            int piv = c;
            for (int r = c + 1; r < n; r++)
                if (Math.abs(A[r][c]) > Math.abs(A[piv][c])) piv = r;
            double[] t = A[c]; A[c] = A[piv]; A[piv] = t;
            if (Math.abs(A[c][c]) < 1e-12) return null;
            for (int r = c + 1; r < n; r++) {
                double f = A[r][c] / A[c][c];
                for (int k = c; k <= n; k++) A[r][k] -= f * A[c][k];
            }
        }
        double[] x = new double[n];
        for (int r = n - 1; r >= 0; r--) {
            double s = A[r][n];
            for (int k = r + 1; k < n; k++) s -= A[r][k] * x[k];
            x[r] = s / A[r][r];
        }
        return x;
    }

    private static ImagePlus warp(ImagePlus imp, double[][] q, int w, int h) {
        double[] H = homography(q, w, h);
        ImageProcessor ip = imp.getProcessor();
        ip.setInterpolationMethod(ImageProcessor.BILINEAR);
        int sw = ip.getWidth(), sh = ip.getHeight();

        ImageProcessor out = ip.createProcessor(w, h);
        boolean color = ip instanceof ColorProcessor;

        if (H != null) {
            for (int v = 0; v < h; v++) {
                for (int u = 0; u < w; u++) {
                    double den = H[6] * u + H[7] * v + 1.0;
                    double x = (H[0] * u + H[1] * v + H[2]) / den;
                    double y = (H[3] * u + H[4] * v + H[5]) / den;
                    if (x < 0 || y < 0 || x > sw - 1 || y > sh - 1) continue;
                    if (color) out.set(u, v, ip.getPixelInterpolated(x, y));
                    else out.setf(u, v, (float) ip.getInterpolatedValue(x, y));
                }
            }
        }
        ImagePlus res = new ImagePlus(imp.getTitle() + "_tmp", out);
        res.setCalibration(imp.getCalibration());
        return res;
    }

    private static String stripExt(String name) {
        int i = name.lastIndexOf('.');
        return i > 0 ? name.substring(0, i) : name;
    }
}
\`\`\`

## 6. Errores frecuentes

### Aplicar bien los parámetros

Los valores documentados (Shift, Angle, SNR, W&L) corresponden a imágenes
concretas. Cada imagen exige estimar sus propios parámetros a partir de la
degradación observada.

### Conformarse con la primera pasada de la máscara FFT

La eliminación de tramas es iterativa. Volver a aplicar la FFT sobre la imagen
corregida permite comprobar qué frecuencias quedaron enmascaradas y refinar la
máscara para reducir la interferencia restante.

### Interpretar una coincidencia aislada como clonación

La identificación de zonas clonadas se apoya en la coincidencia simultánea de
varios parámetros (media, circularidad, AR, redondez y solidez). Un solo valor
coincidente no es evidencia suficiente.

### Omitir el ajuste de contraste final

Tras el procesado en el dominio de la frecuencia, la información relevante
(como la huella dactilar del ejercicio 2) puede no ser visible hasta ajustar
los parámetros W&L. El ajuste de contraste forma parte del procedimiento, no
es un retoque opcional.

## Análisis y criterio propio

La elección de la técnica depende del tipo de degradación, no de la
herramienta. Antes de procesar conviene diagnosticar: un desenfoque de
movimiento no se resuelve con FFT, y una trama periódica no se resuelve con
deconvolución. El dominio en el que se trabaja (espacial o frecuencial) viene
determinado por dónde se concentra el problema.

La documentación de parámetros tiene valor técnico. Registrar los valores de
cada filtro y del ajuste W&L permite reproducir el procesado, auditarlo y
defender el resultado, algo especialmente relevante cuando la imagen puede
tener valor probatorio.

## Conclusiones

Los cuatro procedimientos cubren los problemas más habituales en el examen de
imágenes: degradación por movimiento, interferencia periódica, manipulación
interna y distorsión geométrica. Todos ellos se han ejecutado con ImageJ, con
parámetros documentados y resultados verificables.

La diferencia entre un ajuste visual improvisado y un procedimiento forense es
que este último puede repetirse, explicarse y revisarse. Esa trazabilidad es la
que da valor al resultado más allá de la propia imagen mejorada.

## Referencias

- [ImageJ — Documentación oficial (NIH)](https://imagej.nih.gov/ij/docs/)
- [ImageJ — FFT (Process menu)](https://imagej.nih.gov/ij/docs/menus/process.html#fft)
- [ImageJ — Adjust » Window/Level](https://imagej.nih.gov/ij/docs/guide/146-28.html)
