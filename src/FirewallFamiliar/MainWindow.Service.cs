using System;
using System.Threading.Tasks;
using FirewallFamiliar.Core;

namespace FirewallFamiliar;

/// <summary>
/// Relevo con el servicio de Windows: mientras esta ventana está abierta, es ella la que bloquea
/// (con todos los detalles a la vista). Al cerrarla, el servicio vuelve a encargarse solo.
/// </summary>
public partial class MainWindow
{
    private PipeChannel? _serviceLink;

    /// <summary>Hay servicio instalado: cerrar la ventana no deja el PC sin protección.</summary>
    private bool ServiceProtects => _serviceLink != null || ServiceSetup.IsInstalled;

    /// <summary>Cuánto tardó cada paso del relevo con el servicio (sale en la consola al abrir).</summary>
    private string _serviceTiming = "";

    private async Task TakeOverFromServiceAsync()
    {
        var sw = System.Diagnostics.Stopwatch.StartNew();
        string Lap() { string t = sw.Elapsed.TotalSeconds.ToString("0.0"); sw.Restart(); return t; }
        var (installed, running) = await Task.Run(() =>
        {
            bool i = ServiceSetup.IsInstalled;
            return (i, i && ServiceSetup.IsRunning);
        });
        _serviceTiming = "comprobar " + Lap();
        if (!installed) return;
        if (!running) { await Task.Run(ServiceSetup.Start); _serviceTiming += ", arrancar " + Lap(); }
        var ch = await PipeChannel.ConnectAsync(5000);
        _serviceTiming += ", conectar " + Lap();
        if (ch == null)
        {
            Log("⚠ El servicio de Firewall Familiar no responde. Esta ventana bloquea por su cuenta.");
            return;
        }
        await ch.SendAsync(new PipeMessage { T = "pausa" });
        var deadline = DateTime.Now.AddSeconds(8);
        while (DateTime.Now < deadline)
        {
            var read = ch.ReadAsync();
            if (await Task.WhenAny(read, Task.Delay(deadline - DateTime.Now)) != read) break;
            var m = await read;
            if (m == null) break;
            if (m.T != "pausado") continue;
            _serviceTiming += ", respuesta " + Lap() + (m.Text.Length > 0 ? " (quitar sus filtros " + m.Text + ")" : "");
            if (!m.Ok)
            {
                Log("⚠ El servicio no ha cedido el control: " + m.Error);
                ch.Dispose();
                return;
            }
            _serviceLink = ch;
            Log("El servicio de Firewall Familiar sigue instalado: al cerrar esta ventana, él vuelve a proteger.");
            _ = ListenToServiceAsync(ch);
            return;
        }
        _serviceTiming += ", sin respuesta " + Lap();
        Log("⚠ El servicio no ha contestado a tiempo. Esta ventana bloquea por su cuenta.");
        ch.Dispose();
    }

    /// <summary>
    /// Se leen los mensajes del servicio (para que la tubería no se llene). Los avisos de control
    /// remoto los sigue vigilando el servicio aunque la ventana esté abierta: se enseñan aquí.
    /// </summary>
    private async Task ListenToServiceAsync(PipeChannel ch)
    {
        PipeMessage? m;
        while ((m = await ch.ReadAsync()) != null)
        {
            if (m.T == "soc-enviar")
            {
                // El servicio no llega al buzón del SOC y, con la ventana abierta, no hay icono: lo manda la ventana
                var req = m;
                _ = Task.Run(async () =>
                {
                    string? error = await SocClient.PostAsync(req.Path, req.Text, req.RemotePort > 0 ? req.RemotePort : 60);
                    await ch.SendAsync(new PipeMessage { T = "soc-resultado", Id = req.Id, Ok = error == null, Error = error ?? "" });
                });
                continue;
            }
            if (m.T != "aviso" || !m.Warning || m.Title.StartsWith("Contraseña")) continue;
            var msg = m;
            _ = Dispatcher.BeginInvoke(() =>
            {
                // Solo en la consola: el servicio ya lo ha guardado en el registro
                ConsoleList.Items.Add(new ConsoleEvent { Time = DateTime.Now, Text = "⚠ " + msg.Text, AppPath = msg.Path.Length > 0 ? msg.Path : null });
                ConsoleList.ScrollIntoView(ConsoleList.Items[^1]);
                if (_tray != null && _settings.TrayAlerts) _tray.Alert(msg.Title, msg.Text, true);
            });
        }
    }

    /// <summary>Al cerrar: se cierra la conexión y el servicio retoma el bloqueo.</summary>
    private void ReturnToService()
    {
        _serviceLink?.Dispose();
        _serviceLink = null;
    }
}
