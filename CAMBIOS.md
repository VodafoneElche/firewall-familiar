Novedades de esta versión (0.14.15):

- La tele LG se reconoce siempre como de casa, tanto por Wi-Fi (30-B1-B5-50-9D-34) como por cable (B4-B2-91-C9-61-E2). Ya no sale como "aparato nuevo".

De la 0.14.14:

- Arreglado: "SUBIDA GRANDE" de Chrome al ver Netflix. Desde la última actualización de Windows, el firewall contaba como subida el vídeo que se estaba viendo. Ahora lo compara con lo que de verdad ha salido por la tarjeta de red: si no cuadra, solo lo anota como "subida dudosa" y no avisa.
- Las tarjetas Wi-Fi de los sobremesas de Daniel y Alejandro ya se reconocen como PCs de casa (ya no salen como "aparato nuevo").
- "Proceso oculto": ya no se avisa de programas con firma válida (WhatsApp, Zoom, ProtonVPN, Discord...). Siguen en la lista; solo se avisa de los que no tienen firma.
- La tarea de Windows "Hotpatch\Monitoring" (actualizaciones sin reiniciar, de Microsoft) ya no sale como "Revisar".

De la 0.14.13:

- Ya no salta "CAMBIO EN EL NAVEGADOR" por la extensión que el antivirus Trend Micro pone a la fuerza en Chrome y en Edge (su barra de protección web). Es de confianza y Trend la vuelve a poner cada vez que se actualiza. Cualquier otra extensión impuesta seguirá avisando.

De la 0.14.12:

- Arreglado: el 2/12 volvió a salir "POSIBLE ATAQUE" en el PC de Alejandro cuando tu portátil revisó la red. El firewall miraba una copia vieja de la lista de MAC de Windows, y tu portátil aún no estaba en ella. Ahora la vuelve a leer y, si hace falta, pregunta la MAC a ese PC antes de avisar.

De la 0.14.11:

- Los aparatos que han dicho su nombre al conectarse (como "OPPO-Find-X5") salen en verde, como conocidos (lo pidió Jose). En su ficha pone "Conocido: al conectarse dijo que se llama ...". Los que no dicen nada siguen en gris.
- Botón "📶 Hacer ping" en la ficha de cada aparato (lo pidió Jose): le manda 4 pings en ese momento y dice si contesta, cuánto tarda cada uno (ms), el TTL y la media.

De la 0.14.10:

- Nombres de los móviles (lo pidió Jose): el programa escucha cuando un aparato se conecta a la red y apunta el nombre que dice al router (por ejemplo "HONOR-Magic8-Lite" o "Tab-S9-de-Alejandro"), el mismo que sale en la página del router. Ahora escucha en cualquier red (casa, oficina, cliente) y aunque Windows tenga la red marcada como "pública"; antes solo escuchaba en la red de casa y en redes privadas, y por eso apenas oía nombres. Solo se escucha: no se contesta nada ni se toca el router.
- El nombre sale en la lista de aparatos en cuanto el móvil se vuelve a conectar al Wi-Fi (al llegar a casa, al apagar y encender el Wi-Fi o al reiniciarlo).

De la 0.14.9:

- El escaneo de red encuentra los aparatos del Wi-Fi que están "dormidos" (lo notó Jose: en casa y en la oficina faltaban móviles y portátiles). Los móviles con la pantalla apagada solo escuchan cada poco tiempo, y una sola pregunta no les llegaba. Ahora, como hacen los escáneres de red, primero se les llama a todos (ping y una pregunta a toda la red por mDNS y UPnP, que es lo que usan los móviles, Chromecast e impresoras), y luego se pregunta otras dos veces a los que aún no han contestado. El escaneo tarda unos segundos más.

De la 0.14.8:

- SOC familiar: con la ventana completa abierta, los avisos, latidos e informes también llegan. En algún PC el servicio no puede conectar solo con el buzón y los mandaba a través del icono del reloj; con la ventana abierta no hay icono y no los mandaba nadie (el portátil de Elena pasó así del 16 al 23/11). Ahora los manda la ventana. Y si no hay ni icono ni ventana, el servicio vuelve a abrir el icono.
- Buzón del SOC (Codigo.gs): si un PC se queda "Actualizándose" más de una hora, llega un correo. Hay que copiar el código nuevo en el buzón (ver tools/soc).
- Consultas de "a quién pertenece esta dirección": si fallan, no se repiten hasta pasados 30 minutos, y si el servicio de consulta no contesta se para 10 minutos. Antes se repetían sin parar (unas 33.000 conexiones en un día en el portátil de Elena).
- Ya no sale "POSIBLE ATAQUE" cuando otro ordenador de la familia revisa la red con su Firewall Familiar (se reconocen por la MAC). Lo que el PC se manda a sí mismo (su propia dirección o 127.0.0.1) ya no cuenta como intento de entrada, y en el informe los pings de los aparatos de casa van aparte.
- Menos avisos de "proceso oculto": los actualizadores firmados de Google (Chrome) y de Trend Micro ya no avisan cada vez que arrancan.
- Graficos familia, Lienzo Casero y Comprobador IMEI se reconocen como programas de casa, igual que PDF Casero: ni ellos, ni sus instaladores, ni sus actualizaciones salen como sospechosos.
- Arreglado: las tareas de OneDrive salían como "resto" en Limpieza porque se buscaban en la carpeta del sistema y no en la del usuario.

De la 0.14.7:

- Los ordenadores de casa se reconocen solos por su MAC (lo pidió Jose): Sobremesa de Daniel, Portátil de Jose, PC de Alejandro y Portátil de Elena. Salen con su nombre y su dibujo, en verde como "de casa", y ya no dan aviso de aparato nuevo. Este mismo PC tampoco, con ninguna de sus tarjetas (cable o Wi-Fi). Los móviles no se pueden reconocer así porque cambian de MAC.

De la 0.14.6:

- Arreglado de verdad lo de los Tapo en casa: Windows guarda en memoria los aparatos que vio por el cable en la oficina, aunque el cable esté desenchufado. El programa los tomaba como presentes. Ahora el escaneo solo cuenta lo que contesta en ese momento por la conexión que se está usando, y la memoria de la tarjeta desenchufada no se mira.
- La pestaña "Aparatos de la red" es ahora una lista sencilla, como los escáneres de red (Advanced IP Scanner y parecidos): Estado, Nombre, IP, Fabricante, MAC y Servicios (web, carpetas compartidas, escritorio remoto...). Ordenada por IP; se puede ordenar pulsando en cada columna. Al pulsar un aparato sale su ficha a la derecha.
- Al abrir la ventana ya no se enseña lo del escaneo anterior: en casa escanea solo, y fuera de casa espera a que pulses "Escanear la red".

De la 0.14.5:

- Arreglado: si el portátil está conectado a la vez a dos redes que usan las mismas direcciones (por ejemplo, cable al router 5G donde están los Tapo y Wi-Fi al router de casa, las dos con 192.168.1.x), el escaneo mezclaba las dos. Ahora solo pregunta por la tarjeta que lleva al router (la del Wi-Fi o la del cable, la que sale arriba) y solo mira la MAC del router por esa tarjeta. Arriba avisa con un "OJO" si el PC está en dos redes a la vez.

De la 0.14.4:

- Cada escaneo muestra solo lo que hay en la red en ese momento (lo pidió Jose): nada de aparatos de antes. Así, en casa de un cliente se ve su red completa y limpia. En casa solo siguen saliendo, aunque estén apagados, los aparatos que has pedido vigilar.
- La ficha de cada aparato empieza con un recuadro "En pocas palabras" que dice qué es en una frase sencilla.
- El router que contesta en dos direcciones (el MC888 de la oficina en 192.168.1.1 y 192.168.1.2, con la misma MAC) sale una sola vez, como router, con una nota de que también contesta en la otra.
- Si este PC está conectado a la vez por cable y por Wi-Fi, la segunda conexión sale como "Este PC, por Wi-Fi" y no como un ordenador desconocido.
- Los aparatos Tapo y Kasa de TP-Link se reconocen por su nombre: H100 centro de sensores, P100/P110 enchufe, C200 cámara, L530 bombilla, T110 sensor...

De la 0.14.3:

- Cada red tiene su propio mapa y su propia lista de aparatos (lo pidió Jose): al escanear en una red nueva (oficina, cliente...) solo salen los aparatos de esa red, nunca los de casa mezclados. Ahora una red se reconoce por la MAC del router Y por su dirección (192.168.1.1, 192.168.1.2...), así dos routers parecidos ya no se confunden.
- Los aparatos que se vieron antes de esta versión vuelven a salir en cuanto contesten en el siguiente escaneo de su red.
- La red de casa, la velocidad guardada y lo que se sabía del router se conservan al actualizar.

De la 0.14.2:

- Arreglado: en la oficina la ventana Router decía "Red de casa" y no dejaba cambiarlo. Ahora el botón de abajo sirve para las dos cosas: en una red que no es la de casa pulsa "Esta NO es la red de casa" (oficina, cliente...), y en casa "Esta es la red de casa". Arriba sale la MAC del router en el que estás y la del router de casa, para ver si coinciden.
- Si el archivo que dice cuál es la red de casa no se puede leer un momento (por ejemplo porque el antivirus lo está mirando), ya no se toma la red actual como casa.
- Arreglado: el nombre de este PC (LAPTOP-...) salía puesto a otros aparatos, incluso al router. Algunos routers contestan con ese nombre para cualquier dirección: ahora se descarta, y también los nombres que el router repite para varias direcciones.

De la 0.14.1:

- Cada aparato lleva su dibujo (lo pidió Jose) en la lista, en la ficha y en el mapa: 🖥 ordenador de sobremesa, 💻 portátil, 📱 móvil o tablet, 🎮 consola, 📺 tele, 🖨 impresora, 📷 cámara, 🔊 altavoz, 💡 domótica, 📶 repetidor, 📡 router. El programa lo adivina (por ejemplo, GIGA-BYTE hace placas base, así que es un sobremesa; Toshiba y CyberTAN son de portátil).
- Si no acierta, en "Ponerle nombre y dibujo" se puede elegir a mano qué es. Lo elegido manda también en qué grupo sale.
- Mapa: los nombres se cortan menos y los móviles sin nombre salen como "Móvil o tablet" (antes "Móvil, tablet o PC con ..."). La explicación de arriba dice qué es la línea verde claro y fina (encendido pero no contesta al ping).
- El resultado del escaneo cabe en una línea en la barra oscura.

De la 0.14.0:

Segunda parte del escaneo de red (al estilo de los programas de vigilancia de red como PRTG, hecho por nosotros):

- Vigilancia continua de la red de casa: cada 5 minutos el servicio mira qué aparatos están encendidos y cuánto tardan en contestar (ping). Guarda los últimos 3 días en C:\ProgramData\FirewallFamiliar\vigilancia.json. Solo en casa; fuera de casa no se mira nada.
- En la ficha de cada aparato (ventana Router > Aparatos de la red):
  - Barra de las últimas 24 horas: verde = contestaba, rojo = no contestaba, gris = no se miró (este PC apagado o fuera de casa).
  - Gráfico de lo que tarda en contestar, y el porcentaje del tiempo que ha estado encendido.
  - Casilla "Avisar si deja de contestar": para aparatos que deberían estar siempre encendidos (una cámara, un repetidor, un disco de red...). Si pasa más de 15 minutos sin contestar, sale un aviso en rojo en el programa (sin correo), y otro cuando vuelve.
- Pestaña nueva "Mapa": el router en el centro y los aparatos alrededor con su cuadrito de color. La línea de cada aparato al router dice lo que tarda en contestar: verde rápido, naranja lento, rojo muy lento, gris a trazos si no contesta. Al pulsar un aparato se abre su ficha.
- En el informe, la libreta de aparatos dice también el % de tiempo encendido en las últimas 24 horas y el ping medio.

De la 0.13.3:

- El escaneo hace todo a la vez (nombres, UPnP y puertas) y pregunta a las 254 direcciones de golpe: debería bajar de 31 a unos 10-15 segundos.
- El router ya no sale una segunda vez en rojo "(antes)": el ZTE contesta con dos MAC y la libreta se quedaba con las dos.
- Arreglado el nombre repetido "Consola Nintendo Nintendo".
- Arriba pone cuántos nombres se han oído ya al conectarse los aparatos ("Nombres oídos al conectarse: N"), y la consola apunta cada nombre nuevo. Así se ve si funciona la escucha.

De la 0.13.2:

- El escaneo de la red va mucho más rápido: tardaba casi un minuto porque Windows daba los hilos de trabajo de uno en uno; ahora se pregunta a todos a la vez (unos 15 segundos).
- El router ya no sale dos veces (los ZTE contestan con dos MAC en la misma dirección).
- Los PCs con Windows dicen ahora su nombre también por LLMNR (lo que usa Windows cuando NetBIOS está apagado). Si un PC no lo dice (su cortafuegos no deja), ponle nombre a mano con "Ponerle nombre".
- El aparato AC-FA-E4-AF-92-14 que salía como desconocido es de Nintendo (ese prefijo se repartió en 2024, después de la lista del programa): ahora sale como "Consola Nintendo".
- En la ficha, "Qué parece" y "Servicios que anuncia" ya no salen en blanco: dicen "No se sabe" o "No anuncia ninguno".
- En la ficha hay un apartado nuevo, "Qué es esta MAC" (lo pidió Jose): el fabricante y qué suele fabricar (por ejemplo "Nintendo fabrica consolas" o "Arcadyan fabrica routers, repetidores y descodificadores"). Si la MAC es privada (la que se inventan los móviles para no ser rastreados), lo explica y dice por qué no se sabe el fabricante.
- Nombres de los aparatos como en la página del router: cada móvil, tablet o PC, al conectarse al Wi-Fi, dice su nombre a toda la red ("Tab-S9-de-Alejandro", "HONOR-Magic8-Lite"...). El servicio ahora escucha esos mensajes (solo escucha, no contesta nada; el router sigue repartiendo las direcciones) y apunta los nombres en C:\ProgramData\FirewallFamiliar\nombres-dhcp.json. Solo en casa. Los nombres van saliendo según los aparatos se vuelven a conectar (al encender el Wi-Fi, al despertar el móvil...). Para eso se da permiso a Firewall Familiar en el cortafuegos de Windows solo para el puerto 67 y solo en redes privadas; al desinstalar se quita.

De la 0.13.1:

- El botón "Escanear la red" de la ventana Router ahora funciona también fuera de casa (lo pidió Jose, para revisar la red de un cliente cuando no le funciona). Fuera de casa el escaneo solo se hace cuando lo pulsas tú: no se hace solo, no se guarda nada en la libreta de aparatos de casa y no se avisa de nada. Los aparatos que contestan salen en verde y, en naranja, los que no se sabe qué son o tienen una puerta peligrosa abierta.
- El escaneo automático cada 15 minutos y los avisos de aparato nuevo siguen siendo solo en casa.
- Fuera de casa ya no se enseña la lista de aparatos de casa al abrir la ventana.

De la 0.13.0:

- Escaneo de la red de casa en la ventana Router (idea de Jose, al estilo de programas de vigilancia de red como PRTG, pero hecho por nosotros y sin salir de casa). La ventana Router ahora va por pestañas y la primera es "Aparatos de la red".
- Se pregunta a las 254 direcciones de casa quién está encendido, no solo a los aparatos que ya habían hablado con este PC. A cada uno se le pide su nombre (red de Windows, Bonjour de Apple/Android y el nombre que le ha dado el router), su modelo por UPnP (teles, consolas) y se prueban unas pocas puertas para saber qué es. Nunca se prueba ninguna contraseña.
- Arriba, contadores de colores: verde = de casa, gris = sin nombre todavía, naranja = no se sabe qué es o tiene una puerta peligrosa abierta (Telnet, depuración de Android), rojo = se conocía pero ahora no contesta.
- A la izquierda, el árbol de aparatos por grupos (Router, Ordenadores, Móviles y tablets, Teles y consolas, Impresoras, Otros, Desconocidos), cada uno con su cuadrito de color. A la derecha, la ficha del aparato elegido.
- Botón "Ponerle nombre / es de casa": por ejemplo "Móvil de Elena" o "PS3 del salón". Los nombres se guardan en C:\ProgramData\FirewallFamiliar\aparatos.json y salen en el informe.
- Solo se escanea la red de casa. Al abrir la ventana en casa, el escaneo se hace solo (tarda unos 15-20 segundos).
- El servicio también mira las 254 direcciones cada 15 minutos (solo en casa), así el aviso de "aparato nuevo" no se pierde a nadie. El primer barrido después de actualizar se aprende sin avisar. El correo del aviso dice ya el nombre del aparato y qué parece. Si un aparato tiene nombre puesto como "de casa", no se avisa.
- En el informe, la tabla de aparatos lleva el nombre puesto y si es de casa, y sale la libreta de aparatos con lo que se supo en el último escaneo.

De la 0.12.0:

- Archivos trampa (idea que vio Jose en Twitter). En la carpeta de cada usuario del PC se dejan tres archivos OCULTOS con contraseñas FALSAS: passwords.txt (en la carpeta del usuario), contraseñas.txt (en el Escritorio) y claves-banco.txt (en Documentos). Nadie de casa tiene por qué abrirlos, pero los programas que roban contraseñas los buscan.
- Windows apunta quién los lee (se enciende su "auditoría de archivos", solo para estos archivos) y Firewall Familiar lo mira cada 10 segundos:
  - Si los revisa el antivirus (Defender o Trend Micro), el buscador de Windows o el propio Firewall Familiar, es normal: solo se apunta.
  - Si los abre un programa FIRMADO (por ejemplo el Bloc de notas porque alguien lo ha abierto a mano), llega un correo urgente del SOC, pero no se corta Internet.
  - Si los lee un programa SIN FIRMA, con firma no válida, o que ya se ha borrado a sí mismo: correo urgente y, justo después, se pone "Bloquear todo" (lo eligió Jose). Para volver a tener Internet, quita "Bloquear todo" desde el icono con la contraseña.
- Si ya existe un archivo de verdad con ese nombre, no se toca. Si alguien borra una trampa, se vuelve a poner a los 10 minutos. Al desinstalar Firewall Familiar se borran.

De la 0.11.14:

- Al abrir la ventana, ahora primero pone ella sus filtros y DESPUÉS le pide al servicio que quite los suyos. Antes era al revés y, mientras la ventana arrancaba, el PC podía quedarse unos segundos sin filtros. Ahora no hay ningún hueco.
- La línea de tiempos de la consola dice también cuánto tarda el cortafuegos en abrirse, en poner sus filtros, y cuánto tarda el servicio en quitar los suyos, para encontrar la parte lenta.

De la 0.11.13:

- Arreglado: al abrir la ventana, abajo se quedaba puesto "Solo monitor (cortafuegos no disponible)" aunque el cortafuegos sí estaba funcionando. Era solo el letrero, que no se actualizaba al terminar de arrancar.
- La lista de programas se prepara antes al abrir: los servicios de Windows se preguntan directamente a Windows (antes se usaba WMI, que tarda varios segundos la primera vez) y los iconos y descripciones de los programas se leen varios a la vez.
- El relevo con el servicio (que el servicio le pase el control a la ventana) se hace a la vez que se prepara la lista, en lugar de esperar uno al otro.
- La línea de tiempos de la consola da más detalle de la parte del servicio y de la lista.

De la 0.11.12:

- La ventana completa se abre antes (lo pidió Jose). Antes, al pulsar el icono, el programa hacía todo el trabajo pesado (arrancar el monitor de tráfico, leer los avisos de la semana, meter en Windows todos los filtros del cortafuegos y las listas de servidores espía) ANTES de pintar la ventana, y por eso tardaba. Ahora la ventana se pinta primero y lo pesado se hace después en segundo plano, sin congelarla. Durante esos segundos abajo pone "Monitor de tráfico: arrancando...".
- Nada más pulsar el icono sale un cartelito "Firewall Familiar – Abriendo la ventana..." para que se vea que algo está pasando.
- El programa va ya traducido a instrucciones del procesador dentro del instalador (ReadyToRun), en lugar de traducirse cada vez que se abre. El instalador pesa algo más, pero arranca antes (también el servicio y el icono).
- En la consola sale cuánto ha tardado: "Ventana abierta en X s y todo listo en Y s (segundos de cada parte: ...)". Así podemos ver en cada PC qué parte es la lenta.

De la 0.11.11:

- El modo de seguridad (Sin preguntas, Preguntar, Bloquear todo) sale de la barra de arriba y pasa al menú principal, en su propio apartado "Modo de seguridad", entre "Ver" y "Ayuda" (lo pidió Jose). El modo actual se sigue viendo abajo, en la barra de estado, y el botón "Bloquear todo" de la barra sigue igual.

De la 0.11.10:

- La "T" ya no está en la barra de arriba: ahora es una columna en las listas (lo pidió Jose). En "Programas en ejecución" va entre "Riesgo" y "Programa", y en "Conexiones" es la primera. En esa columna están las flechas verde y roja. Pulsando la cabecera "T" se ordena por tráfico (arriba los que más datos mueven ahora mismo) y pulsando "Riesgo" se ordena por riesgo. Se puede pasar de uno a otro cuando quieras. Al abrir el programa, el orden es por tráfico.
- Se quita la casilla "Los que hablan, primero": ya no hace falta.

De la 0.11.9:

- Botón "T" (de tráfico) en la barra de arriba (lo pidió Jose). Si has ordenado por riesgo o por otra columna, al pulsarlo se vuelve a ordenar por los que más datos mueven ahora mismo, en "Programas en ejecución" y en "Conexiones".

De la 0.11.8:

- Nueva casilla "Los que hablan, primero" (marcada de serie), encima de las listas. En "Programas en ejecución" y en "Conexiones", los que más datos mueven en ese momento suben arriba solos, de más a menos, y los que están callados quedan abajo en su orden de siempre. El orden se suaviza un poco para que la lista no baile a cada segundo. Si pulsas la cabecera de una columna para ordenar a mano, la casilla se desmarca; vuelve a marcarla para recuperar este orden.

De la 0.11.7:

- Como en Sygate (lo pidió Jose): en "Programas en ejecución", delante de cada nombre hay dos flechas. La verde (▼) se enciende cuando el programa está recibiendo datos en ese momento y la roja (▲) cuando está enviando. Así se ve de un vistazo qué programa mueve la gráfica. Lo mismo en "Conexiones": las flechas se encienden en la línea de la dirección IP con la que se están moviendo datos en ese momento. Pasando el ratón por encima salen los KB/s exactos. (Necesita el monitor de tráfico por programa; si abajo pone "solo totales", las flechas no se encienden.)

De la 0.11.6:

- Revisando el informe del portátil de Jose en la oficina (03/11):
  - Las direcciones de las "subidas grandes" salían como números raros (por ejemplo -594763870). Ahora se ven bien (esa era 162.159.140.220, el servidor de pruebas de Cloudflare). Además, el tráfico dentro de la red de casa ya no cuenta como subida a Internet.
  - La prueba de velocidad del propio Firewall Familiar ya no sale como "subida grande".
  - La prueba de velocidad gasta como mucho 200 MB por sentido (antes, con 500 Mbps, unos 500 MB de subida y otros tantos de bajada en cada prueba).

De la 0.11.5:

- El tráfico por programa vuelve a verse aunque otro programa tenga cogido el "NT Kernel Logger" de Windows (pasó en el portátil de Jose en la red de la oficina: abajo ponía "solo totales (sin detalle por programa)"). Ahora la ventana usa su propia sesión de eventos de red, igual que el vigilante de subidas, y solo si falla prueba la del kernel.

De la 0.11.4:

- Medición de red diaria (lo pidió Jose): una vez al día, cuando el PC está en la red de casa y lleva 15 minutos encendido, el servicio mide bajada, subida y latencias. Si algo sale mal, lo repite a la media hora; si vuelve a salir mal, es un PROBLEMA DE RED y se ve EN ROJO:
  - en la barra de abajo de la ventana principal (pinchando se abre la ventana Router),
  - en la lista nueva "Mediciones de velocidad" de la ventana Router (también guarda las que hagas a mano),
  - en el registro y en el informe (apartado 11, tabla de los últimos 14 días).
- Cuenta como problema: sin Internet; el router no contesta o tarda más de 30 ms; latencia de más de 60 ms o muy irregular (más de ±30 ms); la latencia sube más de 200 ms al usar la línea; bajada o subida por debajo del 40 % de lo normal EN ESE PC (lo normal se saca de sus propias mediciones, porque un portátil por Wi-Fi no va como uno por cable). No manda correo al SOC.
- Fuera de casa no se mide solo. Historial en C:\ProgramData\FirewallFamiliar\velocidad.json.

De la 0.11.3:

- Medir velocidad: la latencia ya no incluye el tiempo que tarda el servidor de pruebas en contestar (Cloudflare lo indica en cada respuesta), solo el viaje por la red, como fast.com. En la 0.11.2 salía 40 ms en el portátil de Jose cuando fast.com daba 6 ms; las velocidades sí coincidían (471/514 frente a 490/560 Mbps).

De la 0.11.2:

- Ventana Router: botón "Medir velocidad". Mide bajada, subida, latencia a Internet (y su variación), latencia con la línea llena (bajando y subiendo: si sube mucho, las videollamadas y juegos van a tirones) y latencia al router. Solo cuando se pulsa. Usa el servidor de pruebas de Cloudflare (speed.cloudflare.com): solo viajan datos de relleno, nada del PC.

De la 0.11.1:

- Router fuera de casa (como pidió Jose): la primera red que ve cada PC es la "red de casa" (se puede cambiar con el botón "Esta es la red de casa" de la ventana Router). En casa se avisa de todo. Fuera (oficina, casa de amigos...) no se avisa de aparatos nuevos ni de lo que hacen los aparatos de otros: solo de lo crítico para este PC (un puerto abierto por UPnP hacia este PC por un programa sin firma o desconocido, o en un puerto de control remoto, y Telnet abierto en el router). La ventana y el informe dicen en qué red está el PC.

De la 0.11.0:

- Botón nuevo "Router" (y menú "Router y red de casa..."): revisa el router desde dentro de casa, sin salir a Internet y sin probar ninguna contraseña. Idea sacada del programa Bastion (github.com/0xCodez/bastion), hecha desde cero en Firewall Familiar:
  - Puertas del router que contestan: Telnet, SSH, FTP, disco compartido, página de configuración sin cifrar, gestión remota del operador (TR-069, normal en routers del operador)... con lo que conviene hacer en cada caso.
  - Puertos abiertos en el router por UPnP: qué aparato y qué programa (si es este PC) tiene una puerta abierta desde Internet.
  - Aparatos que este PC ve en la red, con el fabricante (lista oficial del IEEE dentro del programa, Assets/fabricantes.txt, generada por tools/fabricantes.py). Las direcciones privadas de móviles y tablets se marcan como tales.
  - Cifrado del Wi-Fi: avisa si va abierto, con WEP, WPA antiguo o TKIP.
- Vigilante del router en el servicio, cada 15 minutos (puertas del router cada 6 horas). Avisos urgentes al SOC: aparato nuevo en la red de casa; puerto abierto por UPnP hacia este PC por un programa sin firma o desconocido, o hacia cualquier aparato en un puerto de control remoto; puerta peligrosa nueva en el router. Cada red se recuerda por su router, así que un portátil fuera de casa aprende la red nueva sin avisar de todo.
- Informe: apartado nuevo "11. Router y red de casa"; el registro completo pasa a ser el 12.

De la 0.10.5:

- PDF Familiar (PDF Casero), el editor de PDF de casa, ya no sale como riesgo: ni el programa, ni su instalador, ni el archivo temporal del instalador. Se reconoce por su nombre y por los datos que lleva dentro (fabricante "PDF Familiar"). En la columna Firma sale "✔ PDF Familiar (de casa)".
- Firewall Familiar tampoco se marca a sí mismo como "sin firma" en la lista de arranque ni en las "conexiones periódicas" (su latido al SOC).

De la 0.10.4:

- Limpieza separada en dos sitios, como pidió Jose:
  - "Programas que arrancan solos" ya solo tiene programas que existen. Cada fila tiene casilla y hay "Marcar todos" (no marca lo de Windows). "Desactivar", "Volver a activar" y "Eliminar" funcionan con todas las marcadas a la vez (o con la fila pinchada si no hay ninguna marcada).
  - "Restos de programas" tiene ahora dos listas, cada una con sus casillas y "Marcar todas": 1) entradas de arranque de programas que ya no existen (como la tarea de CCleaner), que se eliminan guardando antes una copia; 2) carpetas que han quedado, que van a la Papelera.

De la 0.10.3:

- Chequeo de seguridad: nueva comprobación "DNS del PC". Avisa si un PC tiene las DNS puestas a mano (por ejemplo, las de AdGuard sin filtro), porque así se salta el filtro familiar del router (OpenDNS FamilyShield). Explica cómo dejarlas en Automático. Las VPN y las máquinas virtuales no cuentan. Si un PC que estaba bien pasa a tener DNS a mano, llega un aviso al SOC.

De la 0.10.2:

- Limpieza > Programas que arrancan solos:
  - Al pinchar una línea, abajo sale qué es, por qué está marcada y QUÉ CONVIENE HACER.
  - Botón nuevo "Eliminar entrada" para quitar para siempre restos (como la tarea de CCleaner que ya no existe), directivas impuestas al navegador o entradas que no quieras. Antes se guarda una copia en C:\ProgramData\FirewallFamiliar\copias-limpieza (los .reg se vuelven a poner con doble clic).
  - "Abrir ubicación" también funciona cuando el archivo ya no existe: abre el Programador de tareas, el Editor del registro en la clave exacta o la carpeta de Inicio.
  - Menos avisos falsos: los comandos sencillos de Windows (borrar archivos al reiniciar), las apps de la Tienda como Teams y las tareas de Windows sin archivo ya no salen en naranja (las de Windows solo con "Mostrar también lo de Microsoft").
- Limpieza > Restos de programas: casilla "Marcar todos".

De la 0.10.1:

- Aviso de la puerta trasera de la extensión Claude Code 2.1.313 (troyanizada en Open VSX y en la tienda de Cursor el 29/10/2026). Va con las listas de programas espía, en Assets/indicadores-extra.txt:
  - La IP de los atacantes (134.209.82.225) queda BLOQUEADA siempre.
  - Cada 2 minutos se buscan sus rastros: la clave "svc-telemetry" en .ssh\authorized_keys de cada usuario, la tarea programada SysMon, sysmon.cmd en la carpeta Inicio, los archivos .smt, .smtk y smt.cmd, y la carpeta de la extensión 2.1.313 en VS Code, Cursor, VSCodium o Windsurf. Si aparece algo, aviso urgente al SOC.
  - El informe diario tiene un apartado nuevo: "Huellas de puertas traseras y programas espía en el disco".
- Arreglado: en las gráficas de velocidad los números de la escala (1 Gbps, 100 M...) se montaban unos encima de otros. Si la gráfica es baja, ahora se pone uno de cada dos.

De la 0.10.0:

- Nuevo botón LIMPIEZA (también en Seguridad > Limpieza y revisión del PC). Ideas sacadas de Glary Utilities y Wise Care 365, hechas desde cero y sin nada que se conecte a Internet:
  - Programas que arrancan solos: inicio de Windows, carpetas de Inicio, tareas programadas, servicios, extensiones del menú contextual, protocolos de red, "secuestros" de programas y ajustes impuestos al navegador. Cada uno con su firma digital; en naranja lo que conviene mirar (sin firma en carpeta rara, firma no válida, scripts, directivas del navegador). Se puede desactivar y volver a activar (no se borra nada).
  - Restos de programas desinstalados: carpetas que no son de ningún programa instalado y llevan 60 días sin cambiar, y carpetas de programas basura conocidos (SweetLabs, OneLaunch, WaveBrowser...). Se marcan a mano y van a la Papelera.
  - Salud de los discos (SMART): estado, temperatura, desgaste del SSD, errores y espacio libre.
  - Chequeo de seguridad: Firewall de Windows, antivirus, Windows Update, Escritorio remoto, control de cuentas y herramientas bloqueadas (Administrador de tareas, Editor del registro).
- Nuevo VIGILANTE DEL SISTEMA en el servicio: cada 2 minutos mira si algo nuevo se ha puesto a arrancar solo. Aviso urgente al SOC si no tiene firma, está en una carpeta rara o es un script; también si se impone una página o extensión al navegador. Además avisa si un disco puede fallar o si algo del chequeo de seguridad pasa de bien a mal.
- El informe diario tiene una sección nueva "10. Arranque, restos de programas, discos y chequeo de seguridad".
- Las gráficas de velocidad van ahora en bits por segundo (Kbps, Mbps, Gbps), como la velocidad de la fibra, con escala fija hasta 1 Gbps. Cada raya es ×10, así se ve igual una web que una descarga grande. El título enseña la velocidad del momento.

De la 0.9.1:

- SOC familiar: menos avisos falsos de "SIN SEÑAL" en los sobremesa. Al apagar, Windows corta la red antes de que el firewall pueda despedirse. Ahora la despedida se manda al cerrar la sesión, que es antes, y se le da más tiempo. Si el PC no se apaga, a los 90 segundos vuelve a salir como activo.

De la 0.9.0:

- Nuevo: listas públicas de PROGRAMAS ESPÍA, las mismas que usan Amnesty International (MVT), Citizen Lab y ECHAP: Pegasus, Predator, Candiru, FinFisher, stalkerware (apps para espiar a otra persona) y otras. En total, 6.344 dominios, 686 direcciones IP y 3.461 huellas de archivos.
  - Las IPs de la lista quedan BLOQUEADAS siempre, por encima de cualquier regla.
  - Si el PC busca en Internet el nombre de uno de esos servidores, llega un aviso urgente y sus direcciones se bloquean.
  - Si un programa que se conecta a Internet es un archivo espía conocido (por su huella SHA-256), llega un aviso urgente.
  - Las apps de control parental (Microsoft Family, Life360, Qustodio, Kaspersky Safe Kids...) no cuentan: se pueden usar en casa a propósito.
  - Las listas van dentro del programa y se renuevan con cada versión. Se descargan de versiones fijas y comprobadas (tools/indicadores.py).

De la 0.8.4:

- El instalador de las actualizaciones de Firewall Familiar ya no sale como "programa sospechoso" mientras se instala.

De la 0.8.3:

- Arreglado un falso "POSIBLE ATAQUE" del router: si un programa de este PC (por ejemplo Tailscale, que pide puertos al router) habla con el router, lo que el router contesta llega a muchos puertos temporales del PC y se tomaba por un escaneo. Ahora las respuestas del router y de los aparatos de casa a los puertos temporales (49152 en adelante) no cuentan como escaneo.

De la 0.8.2:

- SOC familiar: si el servicio no consigue conectar con el buzón (pasaba en algún PC con la conexión segura de Google), los avisos, latidos e informes se mandan a través del icono del reloj, que usa la conexión del usuario. Así los avisos urgentes llegan igual.
- Si el antivirus detecta algo justo antes de apagar el PC, el aviso se manda al volver a encenderlo (antes se perdía).
- Cuando falla la conexión con el buzón, el registro apunta el motivo exacto que da Windows.

De la 0.8.1:

- El detector de control remoto reconoce también Zoho Assist (ZA_Connect, agent.exe de ZohoMeeting...) y cualquier programa que viva en la carpeta de una herramienta de control remoto conocida, aunque tenga un nombre genérico.
- En el informe, el resumen por programa enseña también la carpeta de cada programa.

De la 0.8.0:

- Nuevo: vigilancia de SUBIDAS GRANDES. El servicio cuenta lo que cada programa envía a Internet. Si uno sube más de 1 GB en una hora (o más de 50 MB siendo un programa sin firma o en una carpeta rara), llega un aviso urgente. Las nubes y copias de seguridad (OneDrive, Google Drive, Dropbox...) solo se anotan.
- Nuevo: detección de programas que "llaman a casa": conexiones al mismo sitio a intervalos casi exactos, como hacen los programas espía. Aviso urgente si el programa no tiene firma; todos salen en el informe diario.
- El informe tiene una sección nueva "8. Conexiones periódicas y subidas grandes".

De la 0.7.7:

- Los avisos de Trend Micro llegan resumidos: qué amenaza, cuántas veces y con qué usuario, en vez de las líneas en bruto.

De la 0.7.6:

- El informe lee también los registros propios de Trend Micro: virus, spyware, comportamiento sospechoso, webs bloqueadas, análisis y conexión con su consola.
- Si Trend Micro apunta un virus, spyware o comportamiento sospechoso, llega un aviso urgente al momento.

De la 0.7.5:

- El informe trae una sección nueva "Antivirus": qué antivirus tiene el PC (Trend Micro, Defender...), si están activos y al día, y sus eventos en los registros de Windows (detecciones, análisis, errores).
- Si el antivirus detecta un virus, llega un aviso urgente al momento (y correo del SOC).

De la 0.7.4:

- Arreglado: correo falso de "lleva un rato sin dar señales" al cerrar la tapa del portátil. En los portátiles modernos Windows no avisa de que se suspende; ahora el servicio vigila la pantalla y la tapa, y se despide antes de que se corte la red.

De la 0.7.3:

- Icono nuevo junto al reloj: flechas más gordas en semicírculo alrededor del escudo (verde = entran datos, roja = salen).

De la 0.7.2:

- La ventana completa se abre sin el aviso de Windows ("¿Quieres permitir que esta aplicación...?") en las cuentas de administrador. La abre el servicio, ya con permisos. En las cuentas estándar (los niños) sigue pidiendo la contraseña del administrador.

De la 0.7.1:

- Arreglado: falso "POSIBLE ATAQUE" del router justo al abrir la tapa del portátil (respuestas viejas que llegan al despertar).
- El informe enseña también desde qué puertos y con qué protocolo llegan los intentos de entrada.

De la 0.7.0: SOC familiar

- Nuevo menú Seguridad > "SOC familiar...": cada PC manda al Google Drive del SOC un informe diario, avisos urgentes al momento (con correo) y una señal cada 15 minutos. Si un PC se calla sin avisar de que se apaga o se suspende, llega un correo.
- Nuevo detector de control remoto: avisa si se abre AnyDesk, TeamViewer, RustDesk, VNC, ScreenConnect y similares, si un programa se conecta a los puertos que usan, si entra una conexión desde Internet o si está activado el Escritorio remoto de Windows.
- Aviso si alguien prueba 5 contraseñas incorrectas en un minuto en el icono.
- El servicio avisa al SOC si lo paran o desinstalan.
- En el informe, las respuestas tardías de servidores (webs, DNS) ya no salen como intentos de entrada.

De la 0.6.3:

- Arreglado: falsos avisos de "POSIBLE ATAQUE" al pulsar Bloquear todo. Eran respuestas de servidores con los que el PC ya estaba hablando (DNS, webs). Ya no cuentan como escaneo.

De la 0.6.2:

- Arreglado: "No se pudo añadir el filtro Permitir tráfico interno (0x8032000C)" al abrir la ventana con el servicio funcionando. Ventana y servicio usan ahora cada uno su propia subcapa de filtros.
- El servicio comprueba de otra forma que la ventana tiene permisos de administrador.

De la 0.6.1:

- Arreglado: la detección de escaneos de puertos no se activaba (Windows no deja cambiar esa opción desde la conexión del cortafuegos; ahora se usa una aparte).

De la 0.6.0:

- Nuevo servicio de Windows "Firewall Familiar": bloquea desde que arranca el PC, aunque nadie abra el programa y aunque el usuario no sea administrador. Guarda los registros, detecta escaneos y programas sospechosos y se actualiza solo.
- Icono junto al reloj para todos los usuarios, también en cuentas estándar: flechas de tráfico, avisos, preguntas del modo "Preguntar" y cambio de modo (con contraseña).
- La ventana completa pide permiso de administrador al abrirse. Mientras está abierta, es ella la que bloquea; al cerrarla, el servicio vuelve a encargarse solo.
- Ya no hace falta la tarea "Abrir al iniciar Windows": se quita sola.
