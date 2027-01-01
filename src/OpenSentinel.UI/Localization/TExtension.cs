using System.Windows.Data;
using System.Windows.Markup;

namespace OpenSentinel.UI.Localization;

/// <summary>Text im XAML: <c>{l:T Main.Overview}</c>. Wechselt mit der Sprache.</summary>
[MarkupExtensionReturnType(typeof(object))]
public sealed class TExtension(string key) : MarkupExtension
{
    [ConstructorArgument("key")]
    public string Key { get; } = key;

    public override object ProvideValue(IServiceProvider serviceProvider) =>
        new Binding($"[{Key}]") { Source = Localizer.Current, Mode = BindingMode.OneWay }.ProvideValue(serviceProvider);
}
