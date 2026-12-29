using System.Reflection;

[assembly: AssemblyVersion(PureIP.ProductVersion.Value + ".0")]
[assembly: AssemblyFileVersion(PureIP.ProductVersion.Value + ".0")]
[assembly: AssemblyInformationalVersion(PureIP.ProductVersion.Value)]
namespace PureIP {
 internal static class ProductVersion {
  public const string Value="2.1.0";
 }
}
