using System.IO;
using System.Windows;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using OpenSentinel.UI.ViewModels;
using Icon = System.Drawing.Icon;

namespace OpenSentinel.UI.Shell;

/// <summary>
/// Selbst gezeichnete Symbole des Infobereichs. Der Zustand unterscheidet sich in Farbe und Zeichen:
/// Haken (in Ordnung), Ausrufezeichen (Warnung), Strich (keine Überwachung).
/// </summary>
internal static class TrayIcons
{
    private const int Size = 32;

    public static Icon Create(TrayState state)
    {
        var (color, mark) = state switch
        {
            TrayState.Ok => (Color.FromRgb(0x1E, 0x7A, 0x46), "M 9,17 L 14,22 L 23,11"),
            TrayState.Alert => (Color.FromRgb(0xB3, 0x26, 0x1E), "M 16,8 L 16,18 M 16,23 L 16,24"),
            _ => (Color.FromRgb(0x5F, 0x66, 0x70), "M 9,16 L 23,16"),
        };

        var visual = new DrawingVisual();
        using (var context = visual.RenderOpen())
        {
            context.DrawEllipse(new SolidColorBrush(color), new Pen(Brushes.White, 1.5), new Point(16, 16), 15, 15);
            var pen = new Pen(Brushes.White, 4) { StartLineCap = PenLineCap.Round, EndLineCap = PenLineCap.Round };
            context.DrawGeometry(null, pen, Geometry.Parse(mark));
        }

        var bitmap = new RenderTargetBitmap(Size, Size, 96, 96, PixelFormats.Pbgra32);
        bitmap.Render(visual);
        var encoder = new PngBitmapEncoder();
        encoder.Frames.Add(BitmapFrame.Create(bitmap));
        using var png = new MemoryStream();
        encoder.Save(png);
        return ToIcon(png.ToArray());
    }

    // Eine .ico-Datei darf ihr Bild als PNG enthalten: Kopf, ein Verzeichniseintrag, Daten.
    private static Icon ToIcon(byte[] png)
    {
        using var stream = new MemoryStream();
        using var writer = new BinaryWriter(stream);
        writer.Write((ushort)0);
        writer.Write((ushort)1);
        writer.Write((ushort)1);
        writer.Write((byte)Size);
        writer.Write((byte)Size);
        writer.Write((byte)0);
        writer.Write((byte)0);
        writer.Write((ushort)1);
        writer.Write((ushort)32);
        writer.Write(png.Length);
        writer.Write(22);
        writer.Write(png);
        writer.Flush();
        stream.Position = 0;
        return new Icon(stream);
    }
}
