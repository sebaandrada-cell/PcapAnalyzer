// "What to do now" for each guide: one test, what result confirms the
// suspicion, what result rules it out, and what to capture next if it is still
// not clear. Merged into the dictionaries of i18n.ts as `nextStep.<guide>`.
import type { Guide } from './issueGuide.ts'

export interface NextStep {
  test: string
  confirm: string
  discard: string
  capture: string
}

export const NEXT_STEP_KEYS = ['test', 'confirm', 'discard', 'capture'] as const satisfies readonly (keyof NextStep)[]

type NextSteps = Record<Guide, NextStep>

export const nextStepEs: NextSteps = {
  tcpBlocked: {
    test: 'Prueba a conectar a esa IP y ese puerto desde otro equipo de la misma red que el servidor (Test-NetConnection en Windows, nc -vz en Linux).',
    confirm: 'desde la red del servidor conecta y desde la del cliente no: corta algo que está en medio.',
    discard: 'tampoco conecta desde su propia red: el servicio está parado o no escucha en ese puerto.',
    capture: 'en el servidor, filtrando por la IP del cliente. Si el SYN no llega, lo para un equipo del camino.',
  },
  tcpLoss: {
    test: 'Repite la misma transferencia por cable y a una hora tranquila, y compara el porcentaje de retransmisiones.',
    confirm: 'la pérdida baja mucho al cambiar de medio o de hora: es el enlace o su carga.',
    discard: 'la captura avisa de que ella misma perdió paquetes: la pérdida puede ser del equipo que captura y no de la red.',
    capture: 'en los dos extremos a la vez. «Dos puntos de captura» dice qué paquetes se perdieron por el camino.',
  },
  tcpReceiver: {
    test: 'Mira la CPU, la memoria y el disco del equipo que anuncia la ventana cero mientras se repite el problema.',
    confirm: 'el equipo está al límite o la aplicación deja de leer justo en esos momentos.',
    discard: 'el equipo va desahogado y la ventana se reabre en milisegundos: es un pico normal.',
    capture: 'en el equipo saturado, durante el siguiente pico de carga.',
  },
  tcpLatency: {
    test: 'Haz ping al servidor y compáralo con el tiempo de apertura de conexión del aviso.',
    confirm: 'los dos tiempos se parecen: es la distancia o el enlace.',
    discard: 'el ping es mucho más rápido: la red va bien y lo que tarda es el servidor, o un equipo que retiene el SYN.',
    capture: 'en el servidor. El tiempo entre el SYN que recibe y el SYN-ACK que manda es solo suyo.',
  },
  tcpIdle: {
    test: 'Abre una conexión, déjala quieta el tiempo que indica el aviso y vuelve a usarla. Repite con la mitad de ese tiempo.',
    confirm: 'falla con el tiempo largo y funciona con el corto: hay un límite de inactividad en el camino.',
    discard: 'falla también sin esperar, o es el servidor quien cierra con un FIN: no es un límite del firewall.',
    capture: 'en los dos lados del firewall mientras se reanuda la conexión. Se ve si el paquete entra y no sale.',
  },
  tcpTuning: {
    test: 'Repite la transferencia entre los mismos equipos sin pasar por el firewall, el proxy o el optimizador WAN, si hay forma de hacerlo.',
    confirm: 'sin ese equipo en medio la velocidad sube o desaparecen las pausas: es él quien cambia las opciones.',
    discard: 'va igual de lento: el ajuste está en uno de los dos extremos.',
    capture: 'el inicio de la conexión en los dos extremos, para comparar las opciones del SYN que sale y del que llega.',
  },
  outage: {
    test: 'Deja un ping a la puerta de enlace y otro a un destino externo hasta que se repita el corte.',
    confirm: 'fallan los dos a la vez y con el mismo intervalo que indica el aviso: el corte está en la red local.',
    discard: 'la puerta de enlace responde siempre: el corte está más allá, en el router o en el proveedor.',
    capture: 'desde otro puerto del switch, o por cable si era Wi-Fi, durante al menos tres intervalos.',
  },
  slowServer: {
    test: 'Haz la misma petición desde el propio servidor, sin pasar por la red, y mide cuánto tarda.',
    confirm: 'tarda lo mismo en local: el tiempo se va en la aplicación o en lo que ella consulta.',
    discard: 'en local responde rápido: el retraso lo añade un proxy, un balanceador o una inspección por el camino.',
    capture: 'en el servidor, incluida su conexión con la base de datos. El mismo gráfico dirá si espera a otro.',
  },
  dns: {
    test: 'Lanza la misma consulta contra tu servidor DNS y contra otro (nslookup nombre servidor), tres veces cada una.',
    confirm: 'falla o tarda solo con tu servidor DNS.',
    discard: 'los dos dan el mismo resultado: el problema es el nombre o su zona, no tu servidor.',
    capture: 'en el servidor DNS, para ver si la consulta llega y si él espera a su reenviador.',
  },
  tlsHandshake: {
    test: 'Conecta al mismo servidor desde una red sin inspección TLS, por ejemplo con el móvil como punto de acceso.',
    confirm: 'desde ahí funciona: lo rompe la inspección del firewall o del proxy.',
    discard: 'falla igual: es una incompatibilidad entre cliente y servidor (versión, cifrado o certificado).',
    capture: 'solo el inicio de la conexión que falla, sin cortar los paquetes, para ver la alerta y quién la manda.',
  },
  tlsCert: {
    test: 'Abre el servicio en un navegador y mira quién emitió el certificado.',
    confirm: 'está caducado, es de otro nombre o lo emitió alguien que no reconoces.',
    discard: 'lo emite el proxy o el firewall de tu organización: es la inspección TLS y es lo esperado.',
    capture: 'la misma conexión desde otra red. Si el certificado cambia, alguien lo sustituye por el camino.',
  },
  http: {
    test: 'Repite la petición que falla con curl -v desde el cliente y, si puedes, desde el propio servidor.',
    confirm: 'da el mismo error o la misma espera en el servidor: es la aplicación.',
    discard: 'en el servidor va bien: mira el proxy o el balanceador que hay delante.',
    capture: 'entre el balanceador y el servidor, para saber cuál de los dos genera el error.',
  },
  dhcp: {
    test: 'Pide la dirección otra vez (ipconfig /release y /renew en Windows, dhclient -v en Linux) y mira el log del servidor DHCP.',
    confirm: 'el servidor no registra la petición, o registra el rechazo que sale en el aviso.',
    discard: 'esta vez recibe dirección y la conserva: fue algo puntual, quizá un cambio de red.',
    capture: 'en el servidor DHCP o en el relay, filtrando por la MAC del cliente. Se ve si la petición llega.',
  },
  rogue: {
    test: 'Busca la MAC del aviso en la tabla de direcciones del switch y averigua qué hay en ese puerto.',
    confirm: 'el equipo no es uno de tus servidores o routers.',
    discard: 'es un segundo servidor legítimo o un equipo de alta disponibilidad: anótalo para no volver a perseguirlo.',
    capture: 'en la misma VLAN después de desconectarlo, para comprobar que solo contesta el servidor bueno.',
  },
  icmp: {
    test: 'Haz un traceroute desde el equipo afectado hasta el destino que sale en el aviso.',
    confirm: 'el camino termina en el mismo equipo que manda el ICMP, o da vueltas entre los mismos saltos.',
    discard: 'llega al destino: el error fue puntual, o el servicio no escucha en ese puerto.',
    capture: 'en el router que manda el aviso, para ver por qué interfaz entra el paquete.',
  },
  mtu: {
    test: 'Manda un ping grande sin fragmentar por ese camino (ping -M do -s 1472 en Linux, ping -f -l 1472 en Windows) y otro pequeño.',
    confirm: 'el pequeño pasa y el grande no. Baja el tamaño hasta que pase y tendrás el MTU real.',
    discard: 'pasa el de 1472: por ese camino caben paquetes de tamaño completo.',
    capture: 'a los dos lados del túnel, con una transferencia grande en marcha.',
  },
  vpn: {
    test: 'Reinicia solo ese túnel y mira el log de la VPN en los dos extremos a la vez.',
    confirm: 'un extremo registra la negociación y el otro no, o indica qué propuesta no coincide.',
    discard: 'el túnel negocia y pasa tráfico en los dos sentidos: busca en las rutas o en las reglas.',
    capture: 'en la interfaz externa de los dos firewalls, filtrando UDP 500, UDP 4500 y ESP.',
  },
  radius: {
    test: 'Repite la autenticación con un usuario de prueba y busca ese intento en el log del servidor RADIUS.',
    confirm: 'el servidor registra el rechazo con el mismo motivo, o no llega a ver la petición.',
    discard: 'el usuario de prueba entra: el problema es de esa cuenta o de ese equipo.',
    capture: 'en el servidor RADIUS, filtrando por la IP del switch o del AP.',
  },
  windows: {
    test: 'Busca en el controlador de dominio el evento de ese inicio de sesión (4625, 4771 o 4776) a la hora de la captura.',
    confirm: 'el evento trae el mismo código que el aviso.',
    discard: 'no hay evento: la petición fue a otro controlador o no llegó.',
    capture: 'en el controlador de dominio, mientras el usuario vuelve a intentarlo.',
  },
  l2Addressing: {
    test: 'Haz ping a la IP repetida, mira arp -a, desconecta el equipo que crees que la tiene y repite.',
    confirm: 'la IP sigue contestando, con otra MAC: hay dos equipos con ella.',
    discard: 'las dos MAC son del mismo clúster, router virtual o equipo con varias tarjetas.',
    capture: 'solo ARP en esa VLAN durante unos minutos, para ver a todos los que reclaman la IP.',
  },
  l2Topology: {
    test: 'Compara la hora de los cambios con el log de los switches y routers.',
    confirm: 'el mismo puerto o el mismo vecino sube y baja a esas horas.',
    discard: 'coincide con un reinicio o un cambio programado.',
    capture: 'en el enlace sospechoso, el tiempo suficiente para ver varios cambios.',
  },
  security: {
    test: 'Averigua quién usa el equipo de origen y si esa actividad estaba prevista.',
    confirm: 'nadie la reconoce. Aísla el equipo y avisa a seguridad antes de tocar nada más.',
    discard: 'es un escáner autorizado, una herramienta de inventario o una prueba conocida.',
    capture: 'el tráfico de ese equipo hacia todos los destinos, para ver hasta dónde llega.',
  },
  voip: {
    test: 'Haz una llamada entre dos extensiones de la misma red y otra hacia fuera.',
    confirm: 'la interna va bien y la externa falla: es el NAT, el firewall o el enlace.',
    discard: 'fallan las dos: mira la centralita, el terminal o la red local.',
    capture: 'en la centralita, con la señalización (SIP) y el audio (RTP) de una llamada que falle.',
  },
  wifi: {
    test: 'Repite la prueba con el mismo equipo pegado al punto de acceso y, después, por cable.',
    confirm: 'junto al punto de acceso o por cable va bien: es cobertura o interferencia.',
    discard: 'por cable falla igual: el problema no es la Wi-Fi.',
    capture: 'en modo monitor, en el canal del punto de acceso y cerca del cliente que falla.',
  },
  services: {
    test: 'Prueba el mismo servicio desde una red que no pase por ese firewall o proxy.',
    confirm: 'fuera funciona: lo impide una regla, un perfil de aplicación o la inspección SSL.',
    discard: 'fuera falla igual: mira el estado del servicio en la página del proveedor.',
    capture: 'en el cliente, desde antes de abrir la aplicación hasta que falla.',
  },
  routing: {
    test: 'Compara un traceroute de ida desde el cliente con otro de vuelta desde el servidor.',
    confirm: 'no pasan por el mismo firewall.',
    discard: 'los dos pasan por él: puede que la captura solo viera un sentido.',
    capture: 'en la interfaz interna y en la externa del firewall a la vez.',
  },
  time: {
    test: 'Compara la hora del equipo con una fuente fiable (w32tm /stripchart en Windows, chronyc tracking en Linux).',
    confirm: 'se desvía más de unos segundos, o no consigue consultar su servidor.',
    discard: 'está en hora: el que falla es otro equipo o ese servidor NTP concreto.',
    capture: 'UDP 123 en el equipo, durante varias consultas.',
  },
  reach: {
    test: 'Lanza 100 pings seguidos al destino y otros 100 a la puerta de enlace, a la vez.',
    confirm: 'pierde el destino y la puerta de enlace no: el fallo está más allá de tu red local.',
    discard: 'el destino pierde pings pero sus conexiones TCP no tienen retransmisiones: solo está limitando el ping.',
    capture: 'en el lado del destino, con los pings en marcha. Se ve si llega la petición y si sale la respuesta.',
  },
  snmp: {
    test: 'Desde el monitor, consulta a mano el nombre del equipo: snmpget -v2c -c COMUNIDAD IP 1.3.6.1.2.1.1.5.0.',
    confirm: 'no contesta con esa comunidad y sí al ponerla bien: era la comunidad.',
    discard: 'contesta a mano: el sistema de monitorización tiene guardados otros datos para ese equipo.',
    capture: 'UDP 161 en el propio equipo o en el puerto al que se conecta. Si la consulta llega, el que calla es él.',
  },
  bgp: {
    test: 'Mira el estado del vecino y la hora del último corte en los dos routers (show bgp summary, get router info bgp summary).',
    confirm: 'los dos registran el corte a la hora de la captura y con el mismo motivo.',
    discard: 'la sesión lleva más tiempo levantada que la propia captura: el aviso es de otro vecino.',
    capture: 'en los dos routers a la vez, filtrando TCP 179. Se ve cuál deja de mandar keepalives, o si se pierden por el camino.',
  },
  mail: {
    test: 'Manda un correo de prueba desde el mismo equipo, con la misma cuenta y al mismo destinatario.',
    confirm: 'vuelve a rechazarlo con el mismo código.',
    discard: 'sale bien: era un rechazo temporal, o solo falla con cierto destinatario o adjunto.',
    capture: 'no hace falta otra captura: el motivo completo está en el log del servidor de correo a esa hora.',
  },
  database: {
    test: 'Conéctate desde el equipo de la aplicación con un cliente de la base de datos y la misma cuenta.',
    confirm: 'da el mismo código de error.',
    discard: 'entra bien: la aplicación usa otra cuenta, otra base de datos u otro servidor.',
    capture: 'no hace falta otra captura: el log de la base de datos tiene más detalle que los paquetes.',
  },
  storm: {
    test: 'Desconecta el puerto sospechoso durante diez segundos y mira el contador de broadcast del switch.',
    confirm: 'el broadcast cae de golpe al desconectarlo.',
    discard: 'sigue igual: el origen está en otro puerto o en otro switch. Repite un salto más arriba.',
    capture: 'en otro puerto de la misma VLAN durante unos segundos, para ver si llegan las mismas tramas repetidas.',
  },
  burst: {
    test: 'Apunta los descartes de salida del puerto, espera a que se repita el problema y vuelve a leerlos.',
    confirm: 'el contador sube justo cuando hay una ráfaga.',
    discard: 'no sube en ningún puerto del camino: la pérdida viene de otro sitio, como errores en un cable o el Wi-Fi.',
    capture: 'a los dos lados del switch sospechoso. «Dos puntos de captura» dice qué paquetes entran y no salen.',
  },
  generic: {
    test: 'Repite la acción que falla mientras capturas, y apunta la hora exacta.',
    confirm: 'el mismo aviso vuelve a salir a esa hora.',
    discard: 'el fallo se repite y el aviso no: la causa es otra.',
    capture: 'desde antes de empezar la prueba, en el equipo afectado.',
  },
}

export const nextStepEn: NextSteps = {
  tcpBlocked: {
    test: 'Try to connect to that IP and port from another host on the same network as the server (Test-NetConnection on Windows, nc -vz on Linux).',
    confirm: 'it connects from the server\'s network and not from the client\'s: something in between cuts it.',
    discard: 'it does not connect from its own network either: the service is down or not listening on that port.',
    capture: 'on the server, filtered by the client\'s IP. If the SYN never arrives, a device on the path stops it.',
  },
  tcpLoss: {
    test: 'Repeat the same transfer over cable and at a quiet time, and compare the retransmission percentage.',
    confirm: 'loss drops a lot when the medium or the time changes: it is the link or its load.',
    discard: 'the capture warns that it dropped packets itself: the loss may belong to the capturing machine, not the network.',
    capture: 'at both ends at once. "Two capture points" tells which packets were lost on the way.',
  },
  tcpReceiver: {
    test: 'Watch CPU, memory and disk on the host that announces the zero window while the problem repeats.',
    confirm: 'the host is at its limit, or the application stops reading at those moments.',
    discard: 'the host is idle and the window reopens within milliseconds: a normal peak.',
    capture: 'on the overloaded host, during the next load peak.',
  },
  tcpLatency: {
    test: 'Ping the server and compare it with the connection setup time in the finding.',
    confirm: 'both times are similar: it is distance or the link.',
    discard: 'the ping is much faster: the network is fine and the server, or a device that holds the SYN, is what takes long.',
    capture: 'on the server. The time between the SYN it receives and the SYN-ACK it sends is its own.',
  },
  tcpIdle: {
    test: 'Open a connection, leave it idle for the time shown in the finding and use it again. Repeat with half that time.',
    confirm: 'it fails with the long wait and works with the short one: there is an idle limit on the path.',
    discard: 'it also fails without waiting, or the server closes it with a FIN: not a firewall limit.',
    capture: 'on both sides of the firewall while the connection resumes. You will see whether the packet goes in and does not come out.',
  },
  tcpTuning: {
    test: 'Repeat the transfer between the same hosts bypassing the firewall, proxy or WAN optimiser, if there is a way.',
    confirm: 'without that device the speed rises or the pauses go away: it is the one changing the options.',
    discard: 'it is just as slow: the setting is on one of the two ends.',
    capture: 'the start of the connection at both ends, to compare the options of the SYN that leaves and the one that arrives.',
  },
  outage: {
    test: 'Leave one ping to the gateway and another to an external host running until the cut happens again.',
    confirm: 'both fail together and at the interval shown in the finding: the cut is in the local network.',
    discard: 'the gateway always answers: the cut is further away, at the router or the provider.',
    capture: 'from another switch port, or over cable if it was Wi-Fi, for at least three intervals.',
  },
  slowServer: {
    test: 'Make the same request from the server itself, without crossing the network, and time it.',
    confirm: 'it takes the same locally: the time goes in the application or in something it queries.',
    discard: 'it answers fast locally: a proxy, load balancer or inspection on the path adds the delay.',
    capture: 'on the server, including its connection to the database. The same chart will show if it is waiting for something else.',
  },
  dns: {
    test: 'Run the same query against your DNS server and against another one (nslookup name server), three times each.',
    confirm: 'it fails or is slow only with your DNS server.',
    discard: 'both give the same result: the problem is the name or its zone, not your server.',
    capture: 'on the DNS server, to see whether the query arrives and whether it waits for its forwarder.',
  },
  tlsHandshake: {
    test: 'Connect to the same server from a network without TLS inspection, for example a phone hotspot.',
    confirm: 'it works from there: the firewall or proxy inspection breaks it.',
    discard: 'it fails the same way: client and server are incompatible (version, cipher or certificate).',
    capture: 'just the start of the failing connection, with full packets, to see the alert and who sends it.',
  },
  tlsCert: {
    test: 'Open the service in a browser and check who issued the certificate.',
    confirm: 'it has expired, is for another name, or was issued by someone you do not recognise.',
    discard: 'your organisation\'s proxy or firewall issues it: that is TLS inspection and is expected.',
    capture: 'the same connection from another network. If the certificate changes, someone replaces it on the way.',
  },
  http: {
    test: 'Repeat the failing request with curl -v from the client and, if you can, from the server itself.',
    confirm: 'the server gives the same error or the same wait: it is the application.',
    discard: 'it works on the server: look at the proxy or load balancer in front of it.',
    capture: 'between the load balancer and the server, to know which of the two produces the error.',
  },
  dhcp: {
    test: 'Request the address again (ipconfig /release and /renew on Windows, dhclient -v on Linux) and check the DHCP server log.',
    confirm: 'the server does not log the request, or logs the refusal shown in the finding.',
    discard: 'this time it gets an address and keeps it: a one-off, perhaps a network change.',
    capture: 'on the DHCP server or the relay, filtered by the client\'s MAC. You will see whether the request arrives.',
  },
  rogue: {
    test: 'Look up the MAC from the finding in the switch address table and find out what is on that port.',
    confirm: 'the device is not one of your servers or routers.',
    discard: 'it is a second legitimate server or a high-availability pair: write it down so nobody chases it again.',
    capture: 'on the same VLAN after unplugging it, to check that only the right server answers.',
  },
  icmp: {
    test: 'Run a traceroute from the affected host to the destination in the finding.',
    confirm: 'the path ends at the device that sends the ICMP, or goes round the same hops.',
    discard: 'it reaches the destination: the error was a one-off, or the service does not listen on that port.',
    capture: 'on the router that sends the message, to see which interface the packet comes in through.',
  },
  mtu: {
    test: 'Send a large ping without fragmenting along that path (ping -M do -s 1472 on Linux, ping -f -l 1472 on Windows) and a small one.',
    confirm: 'the small one gets through and the large one does not. Lower the size until it passes and you have the real MTU.',
    discard: 'the 1472 one gets through: full-size packets fit on that path.',
    capture: 'on both sides of the tunnel, with a large transfer running.',
  },
  vpn: {
    test: 'Restart only that tunnel and watch the VPN log at both ends at once.',
    confirm: 'one end logs the negotiation and the other does not, or it says which proposal does not match.',
    discard: 'the tunnel negotiates and carries traffic both ways: look at routes or rules.',
    capture: 'on the external interface of both firewalls, filtering UDP 500, UDP 4500 and ESP.',
  },
  radius: {
    test: 'Repeat the authentication with a test user and look for that attempt in the RADIUS server log.',
    confirm: 'the server logs the reject with the same reason, or never sees the request.',
    discard: 'the test user gets in: the problem is that account or that device.',
    capture: 'on the RADIUS server, filtered by the IP of the switch or access point.',
  },
  windows: {
    test: 'On the domain controller, look for the event of that logon (4625, 4771 or 4776) at the time of the capture.',
    confirm: 'the event carries the same code as the finding.',
    discard: 'there is no event: the request went to another controller or never arrived.',
    capture: 'on the domain controller, while the user tries again.',
  },
  l2Addressing: {
    test: 'Ping the repeated IP, check arp -a, unplug the host you think owns it and repeat.',
    confirm: 'the IP still answers, with another MAC: two hosts have it.',
    discard: 'both MACs belong to the same cluster, virtual router or multi-homed host.',
    capture: 'only ARP on that VLAN for a few minutes, to see everyone who claims the IP.',
  },
  l2Topology: {
    test: 'Compare the time of the changes with the switch and router logs.',
    confirm: 'the same port or neighbour goes up and down at those times.',
    discard: 'it matches a reboot or a planned change.',
    capture: 'on the suspect link, long enough to see several changes.',
  },
  security: {
    test: 'Find out who uses the source host and whether that activity was planned.',
    confirm: 'nobody recognises it. Isolate the host and tell security before touching anything else.',
    discard: 'it is an authorised scanner, an inventory tool or a known test.',
    capture: 'that host\'s traffic to every destination, to see how far it reaches.',
  },
  voip: {
    test: 'Place one call between two extensions on the same network and another to the outside.',
    confirm: 'the internal one is fine and the external one fails: it is NAT, the firewall or the link.',
    discard: 'both fail: look at the PBX, the handset or the local network.',
    capture: 'on the PBX, with the signalling (SIP) and audio (RTP) of a call that fails.',
  },
  wifi: {
    test: 'Repeat the test with the same device next to the access point and then over cable.',
    confirm: 'next to the access point or over cable it is fine: coverage or interference.',
    discard: 'it fails over cable too: Wi-Fi is not the problem.',
    capture: 'in monitor mode, on the access point\'s channel and close to the failing client.',
  },
  services: {
    test: 'Try the same service from a network that does not go through that firewall or proxy.',
    confirm: 'it works outside: a rule, an application profile or SSL inspection prevents it.',
    discard: 'it fails outside too: check the service status on the provider\'s page.',
    capture: 'on the client, from before opening the application until it fails.',
  },
  routing: {
    test: 'Compare a traceroute from the client to the server with one from the server back.',
    confirm: 'they do not go through the same firewall.',
    discard: 'both go through it: the capture may just have seen one direction.',
    capture: 'on the internal and external interfaces of the firewall at once.',
  },
  time: {
    test: 'Compare the host\'s clock with a reliable source (w32tm /stripchart on Windows, chronyc tracking on Linux).',
    confirm: 'it is off by more than a few seconds, or cannot query its server.',
    discard: 'it is on time: another host or that particular NTP server is the one failing.',
    capture: 'UDP 123 on the host, for several queries.',
  },
  reach: {
    test: 'Send 100 pings in a row to the target and another 100 to the default gateway, at the same time.',
    confirm: 'the target loses pings and the gateway does not: the fault is beyond your local network.',
    discard: 'the target loses pings but its TCP connections show no retransmissions: it is only rate-limiting pings.',
    capture: 'on the target side, with the pings running. It shows whether the request arrives and the reply leaves.',
  },
  snmp: {
    test: 'From the monitor, query the device name by hand: snmpget -v2c -c COMMUNITY IP 1.3.6.1.2.1.1.5.0.',
    confirm: 'it stays silent with that community and answers once it is corrected: it was the community.',
    discard: 'it answers by hand: the monitoring system has other details stored for that device.',
    capture: 'UDP 161 on the device itself or on the port it is plugged into. If the query arrives, the device is the silent one.',
  },
  bgp: {
    test: 'Check the neighbour state and the time of the last drop on both routers (show bgp summary, get router info bgp summary).',
    confirm: 'both log the drop at the time of the capture and for the same reason.',
    discard: 'the session has been up for longer than the capture: the finding is about another neighbour.',
    capture: 'on both routers at once, filtering TCP 179. It shows which one stops sending keepalives, or whether they are lost on the way.',
  },
  mail: {
    test: 'Send a test message from the same device, with the same account and to the same recipient.',
    confirm: 'it is refused again with the same code.',
    discard: 'it goes through: it was a temporary refusal, or it only fails with a given recipient or attachment.',
    capture: 'no other capture is needed: the full reason is in the mail server log at that time.',
  },
  database: {
    test: 'Connect from the application host with a database client and the same account.',
    confirm: 'it gives the same error code.',
    discard: 'it gets in: the application uses another account, another database or another server.',
    capture: 'no other capture is needed: the database log has more detail than the packets.',
  },
  storm: {
    test: 'Unplug the suspect port for ten seconds and watch the broadcast counter of the switch.',
    confirm: 'broadcast drops at once when it is unplugged.',
    discard: 'nothing changes: the source is on another port or another switch. Repeat one hop up.',
    capture: 'on another port of the same VLAN for a few seconds, to see whether the same repeated frames arrive.',
  },
  burst: {
    test: 'Write down the output drops of the port, wait for the problem to happen again and read them once more.',
    confirm: 'the counter goes up right when there is a burst.',
    discard: 'it does not go up on any port of the path: the loss comes from elsewhere, such as cable errors or Wi-Fi.',
    capture: 'on both sides of the suspect switch. "Two capture points" shows which packets go in and do not come out.',
  },
  generic: {
    test: 'Repeat the action that fails while capturing, and write down the exact time.',
    confirm: 'the same finding appears again at that time.',
    discard: 'the failure repeats and the finding does not: the cause is something else.',
    capture: 'from before the test starts, on the affected host.',
  },
}
