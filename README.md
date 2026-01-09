## Ououtlook-no-popup
A tiny utility to disable the Outlook security popup when attempting to send an email/appointment using COM (This occurs when the anti-virus is out of date) using only memory reads and writes.

![alt text](media/popup.png)

### How is the popup managed
`olmapi32.dll` is the module responsible for whether a popup should appear or not. It uses the `wscapi!WscGetSecurityProviderHealth` function to determine whether or not the anti-virus is up to date. The class `CSecuritySettings` which manages this caches the health state at offsets `0x74` and `0x78`, these can simply be written the value `1` into in order to disable the popup.

### What this utility does
It simply resolves the address of `CSecuritySettings` by scanning for the two virtual function tables it points to, their addresses are found inside of the constructor `CSecuritySettings::CSecuritySettings()`. After finding the address it writes the value `1` into both class members holding the state about whether or not the anti-virus is up to date.

![alt text](media/code.png)