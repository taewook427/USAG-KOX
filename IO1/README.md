## IO1

안드로이드용 통합 입출력/채널링 인터페이스 Integrated Read/Write/Channeling Interface for Android

#### Java

```java
class IO1 {
    class VFile implements Parcelable {
        VFile(File file)
        VFile(Uri uri, boolean isDir)

        boolean Rename(Context context, String newName)
        boolean Delete(Context context)
        Uri GetUri()

        boolean Exists(Context context)
        boolean IsDir(Context context)
        String GetName(Context context)
        long GetSize(Context context)
        List<VFile> ListDir(Context context)

        InputStream OpenReader(Context context)
        OutputStream OpenWriter(Context context, boolean isAppend)
        VFile CreateFile(Context context, String mimeType, String displayName)
        VFile CreateDir(Context context, String displayName)
    }

    void SelectFile(ActivityResultLauncher<Intent> launcher, boolean multi)
    void SelectFolder(ActivityResultLauncher<Intent> launcher)
    List<VFile> HandleSelectedFile(Intent data)
    VFile HandleSelectedFolder(Intent data)

    VFile GetLocal(Context context, String name)
    VFile CreateDownloadsFile(Context context, String name)
    byte[] ReadFile(Context context, String name)
    void WriteFile(Context context, String name, byte[] data)
    void WriteFile(Context context, String name, String data)

    class VEvent {
        String action;
        Parcelable data;

        VEvent(String action, Parcelable data)
    }

    MutableLiveData<Integer>[4] IntSlots
    MutableLiveData<Long>[4] LongSlots
    MutableLiveData<Double>[4] DoubleSlots
    MutableLiveData<String>[4] StringSlots
    MutableLiveData<VEvent> ToSvcBus
    MutableLiveData<VEvent> ToMainBus

    synchronized IO1 GetIO() // singleton generator

    void SetInt(int index, int value)
    void SetLong(int index, long value)
    void SetDouble(int index, double value)
    void SetString(int index, String value)
    void SendToSvc(String action, Parcelable data)
    void SendToMain(String action, Parcelable data)
}
```

#### Android Project

```
mainfests/
    AndroidManifest.xml #set main activity, service, permissions
java/
    com.example.package/
        code.java #codes here
assets/ #app - new - folder - asset folder
    data.html #datas that can be used by app
res/
    drawable/ #drawable - new - vector asset - search, add
        icon.xml #icon or component xml
    layout/
        mainview.xml #screen xml
    mipmap/ #res - new - image asset - add foreground, background image
    values/
        themes.xml #general button, background design
        colors.xml
        strings.xml
        styles.xml #defines component design
    xml/
        config.xml #config for some apps
build.gradle.kts #file - project structure - dependency - add, version info
```

- Align and Sign Release build with jks keyfile
- There is two memory limit: Device limit and VM limit
    - Modern Android device RAM is 6~16 GB
    - But memory that one process can use is limited as VM memory, usually 256 MB
    - Use independent process to bypass this limit
- Declare largeheap in AndroidManifest to extend VM limit to 512 MB
- JNI Native Calls are not limited by VM memory
