using System.Windows.Controls;
using System.Windows.Input;
using OpenSentinel.UI.ViewModels;

namespace OpenSentinel.UI.Designs.Classic;

public partial class ProcessesView : UserControl
{
    public ProcessesView() => InitializeComponent();

    // Pfeiltasten wie in einem Baum: rechts klappt auf, links zu.
    private void OnTreeKeyDown(object sender, KeyEventArgs e)
    {
        if (Tree.SelectedItem is ProcessRow { HasChildren: true } row && e.Key is Key.Left or Key.Right)
        {
            row.IsExpanded = e.Key == Key.Right;
            e.Handled = true;
        }
    }
}
