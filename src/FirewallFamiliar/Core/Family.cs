using System;
using System.Collections.Generic;

namespace FirewallFamiliar.Core;

/// <summary>
/// Ordenadores (y la tele) de la familia, conocidos por su MAC (la de su tarjeta Wi-Fi o de cable).
/// Salen con su nombre y como "de casa", y nunca dan aviso de aparato nuevo.
/// Los móviles no están: cambian de MAC (dirección privada). Para añadir un PC nuevo, se pone aquí
/// y sale en la siguiente versión; mientras, se le puede poner nombre en Router > Aparatos de la red.
/// </summary>
public static class Family
{
    private static readonly Dictionary<string, (string Name, string Kind)> Known = new(StringComparer.OrdinalIgnoreCase)
    {
        ["10-FF-E0-A7-EE-E4"] = ("Sobremesa de Daniel", "sobremesa"),
        ["F4-26-79-2D-86-C9"] = ("Portátil de Jose (Wi-Fi)", "portatil"),
        ["C8-58-B3-F8-A0-52"] = ("Sobremesa de Daniel (Wi-Fi)", "sobremesa"),
        ["34-5A-60-33-36-75"] = ("PC de Alejandro", "sobremesa"),
        ["C8-A3-E8-5C-00-21"] = ("PC de Alejandro (Wi-Fi)", "sobremesa"),
        ["C8-3D-D4-95-24-F9"] = ("Portátil de Elena", "portatil"),
        // Otros aparatos fijos de casa (no son PCs: no cuentan para "PC de casa revisando la red")
        ["30-B1-B5-50-9D-34"] = ("Tele LG (Wi-Fi)", "tele"),
        ["B4-B2-91-C9-61-E2"] = ("Tele LG (cable)", "tele"),
    };

    /// <summary>Es uno de los ordenadores de la familia (no la tele u otro aparato).</summary>
    public static bool IsPc(string kind) => kind is "sobremesa" or "portatil";

    public static (string Name, string Kind)? Lookup(string mac) =>
        Known.TryGetValue(mac, out var f) ? f : null;
}
