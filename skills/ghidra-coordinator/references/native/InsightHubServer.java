package ghidra.server;

import com.google.gson.Gson;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import ghidra.framework.remote.GhidraPrincipal;
import ghidra.framework.remote.User;
import ghidra.framework.store.ItemCheckoutStatus;
import ghidra.framework.store.Version;
import ghidra.framework.store.local.LocalFileSystem;
import ghidra.server.remote.GhidraServer;
import ghidra.server.security.AuthenticationModule;
import ghidra.server.store.RepositoryFile;
import ghidra.server.store.RepositoryFolder;
import ghidra.util.NamingUtilities;
import ghidra.util.exception.DuplicateFileException;
import java.io.BufferedReader;
import java.io.File;
import java.io.InputStreamReader;
import java.lang.reflect.Field;
import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CountDownLatch;
import javax.security.auth.Subject;
import javax.security.auth.callback.Callback;
import javax.security.auth.login.LoginException;

/**
 * Hub-owned Ghidra Server without authentication (docs/HUB.md, Identity). Every client name is provisioned on first
 * login (once per server process) and gets write access to every repository that is not frozen. Line protocol: stdin "call <id> <json>"; stdout
 * lines prefixed "INSIGHT-HUB " (ready, clients <n>, reply <id> <json>). Arguments after the address name repositories
 * that start frozen (read-only for every client). The JVM exits when stdin closes, so a killed hub never leaves an
 * orphaned server.
 */
public class InsightHubServer {
  static final String OWNER="insight-hub";
  static final Gson GSON=new Gson();
  static final Set<String> frozen=ConcurrentHashMap.newKeySet();
  /** Users granted on every repository: at start, then on their first login. A new or adopted repository grants all users itself. */
  static final Set<String> granted=ConcurrentHashMap.newKeySet();
  static RepositoryManager mgr;
  static final CountDownLatch ready=new CountDownLatch(1);

  static Object get(Object o,Class<?> c,String f)throws Exception{Field x=c.getDeclaredField(f);x.setAccessible(true);return x.get(o);}
  static void set(Object o,Class<?> c,String f,Object v)throws Exception{Field x=c.getDeclaredField(f);x.setAccessible(true);x.set(o,v);}
  static synchronized void say(String line){System.out.println("INSIGHT-HUB "+line);System.out.flush();}

  public static void main(String[] a)throws Exception{
    if(a.length<3)throw new IllegalArgumentException("usage: InsightHubServer <root> <port> <address> [frozen repository...]");
    frozen.addAll(Arrays.asList(a).subList(3,a.length));
    Thread input=new Thread(InsightHubServer::commands,"insight-hub-stdin");input.setDaemon(true);input.start();
    GhidraServer.main(new String[]{"-i",a[2],"-ip",a[2],"-p"+a[1],a[0]});
    GhidraServer server=(GhidraServer)get(null,GhidraServer.class,"server");
    mgr=(RepositoryManager)get(server,GhidraServer.class,"mgr");
    set(server,GhidraServer.class,"authModule",new Open());
    synchronized(mgr){for(Repository repository:repositories().values())grantAll(repository);granted.addAll(Arrays.asList(mgr.getUserManager().getUsers()));}
    ready.countDown();
    say("ready");
    Thread clients=new Thread(InsightHubServer::clients,"insight-hub-clients");clients.setDaemon(true);clients.start();
  }

  /** Reads calls until the hub closes the pipe, then stops the JVM. */
  static void commands(){
    try(BufferedReader in=new BufferedReader(new InputStreamReader(System.in,StandardCharsets.UTF_8))){
      for(String line;(line=in.readLine())!=null;){
        String[] parts=line.split(" ",3);
        if(parts.length!=3||!parts[0].equals("call"))continue;
        Object result;
        try{ready.await();result=call(JsonParser.parseString(parts[2]).getAsJsonObject());}
        catch(Exception e){result=Map.of("error",e.getClass().getSimpleName()+": "+Objects.toString(e.getMessage(),""));}
        say("reply "+parts[1]+" "+GSON.toJson(result));
      }
    }catch(Exception ignored){}
    System.exit(0);
  }

  @SuppressWarnings("unchecked")
  static Map<String,Repository> repositories()throws Exception{return (Map<String,Repository>)get(mgr,RepositoryManager.class,"repositoryMap");}
  static Repository repository(String name){
    Repository repository=mgr.getRepository(name);
    if(repository==null)throw new IllegalArgumentException("Repository "+name+" is not loaded");
    return repository;
  }
  static RepositoryFile file(Repository repository,String path)throws Exception{
    int at=path.lastIndexOf('/');
    RepositoryFolder folder=repository.getFolder(OWNER,at<=0?"/":path.substring(0,at),false);
    RepositoryFile file=folder==null?null:folder.getFile(path.substring(at+1));
    if(file==null)throw new IllegalArgumentException("Item "+path+" does not exist in "+repository.getName());
    return file;
  }

  static Object call(JsonObject q)throws Exception{
    String op=q.get("op").getAsString(),name=q.get("repository").getAsString();
    synchronized(mgr){
      UserManager users=mgr.getUserManager();
      if(!users.isValidUser(OWNER))users.addUser(OWNER);
      switch(op){
        case "create":{
          Repository repository;
          try{repository=mgr.createRepository(OWNER,name);}catch(DuplicateFileException e){repository=repository(name);}
          grantAll(repository);return Map.of("created",name);
        }
        case "adopt":{
          // A repository directory copied in by an import: load it like the server does at start and take ownership.
          Repository repository=mgr.getRepository(name);
          if(repository==null){
            File directory=new File(mgr.getRootDir(),NamingUtilities.mangle(name));
            if(!directory.isDirectory())throw new IllegalArgumentException("No repository directory "+directory);
            repository=new Repository(mgr,null,directory,name);
            repositories().put(name,repository);
          }
          repository.setUserPermission(OWNER,User.ADMIN);grantAll(repository);return Map.of("adopted",name);
        }
        case "drop":{
          // Unloads the repository; the hub deletes its directory. Ghidra 12 does not implement RepositoryManager.deleteRepository.
          Repository repository=mgr.getRepository(name);
          if(repository!=null){repository.dispose();repositories().remove(name);}
          return Map.of("dropped",name);
        }
        case "freeze":{
          if(q.get("frozen").getAsBoolean())frozen.add(name);else frozen.remove(name);
          Repository repository=mgr.getRepository(name);if(repository!=null)grantAll(repository);
          return Map.of("frozen",frozen.contains(name));
        }
        case "inspect":return inspect(repository(name));
      }
      Repository repository=repository(name);
      synchronized(repository.getSyncObject()){
        RepositoryFile file=file(repository,q.get("path").getAsString());
        switch(op){
          case "release":file.terminateCheckout(q.get("checkout").getAsLong(),OWNER,true);return Map.of("released",true);
          case "deleteItem":file.delete(-1,OWNER);return Map.of("deleted",true);
          // Deleting a version drops the file from its folder's cache; looking it up again restores it.
          case "deleteVersion":file.delete(q.get("version").getAsInt(),OWNER);InsightHubServer.file(repository,q.get("path").getAsString());return Map.of("deleted",true);
        }
      }
    }
    throw new IllegalArgumentException("Unknown call "+op);
  }

  /** Every item with its versions and checkouts, as Ghidra Server holds them now. */
  static Object inspect(Repository repository)throws Exception{
    List<Object> items=new ArrayList<>();
    synchronized(repository.getSyncObject()){
      // Names come from the file system: RepositoryFile.delete(version) drops the file from its folder's cache.
      LocalFileSystem fs=(LocalFileSystem)get(repository,Repository.class,"fileSystem");
      Deque<RepositoryFolder> folders=new ArrayDeque<>(List.of(repository.getFolder(OWNER,"/",false)));
      while(!folders.isEmpty()){
        RepositoryFolder folder=folders.pop();folders.addAll(Arrays.asList(folder.getFolders()));
        for(String name:fs.getItemNames(folder.getPathname())){
          RepositoryFile file=folder.getFile(name);if(file==null)continue;
          List<Object> versions=new ArrayList<>(),checkouts=new ArrayList<>();
          for(Version v:file.getVersions(OWNER))versions.add(Map.of("version",v.getVersion(),"user",v.getUser(),"time",v.getCreateTime()));
          for(ItemCheckoutStatus c:file.getCheckouts(OWNER))checkouts.add(Map.of("id",String.valueOf(c.getCheckoutId()),"user",c.getUser(),
            "version",c.getCheckoutVersion(),"time",c.getCheckoutTime(),"project",Objects.toString(c.getProjectPath(),"")));
          items.add(Map.of("path",file.getPathname(),"fileId",file.getItem().getFileID(),"versions",versions,"checkouts",checkouts,"checkinActive",file.isCheckinActive()));
        }
      }
    }
    return Map.of("items",items);
  }

  /** Every known user gets write access, or read-only access while the repository is frozen. */
  static void grantAll(Repository repository)throws Exception{for(String user:mgr.getUserManager().getUsers())grant(repository,user);}
  static void grant(Repository repository,String user)throws Exception{
    if(OWNER.equals(user))return;
    User current=repository.getUser(user);
    int wanted=frozen.contains(repository.getName())?User.READ_ONLY:User.WRITE;
    if(current==null||current.getPermissionType()!=wanted)repository.setUserPermission(user,wanted);
  }

  /**
   * Connected clients are the open repository handles. Ghidra disposes them when a client disconnects or its RMI lease
   * ends; the repository manager's server handles are never dropped, so they cannot count clients.
   */
  @SuppressWarnings("unchecked")
  static void clients(){
    int last=-1;
    while(true){
      try{
        int count=0;
        for(Repository repository:repositories().values()){
          List<Object> handles=(List<Object>)get(repository,Repository.class,"handleList");
          synchronized(handles){count+=handles.size();}
        }
        if(count!=last){say("clients "+count);last=count;}
        Thread.sleep(1000);
      }catch(InterruptedException e){return;}catch(Exception e){say("clients-error "+e);return;}
    }
  }

  static class Open implements AuthenticationModule {
    public String authenticate(UserManager users,Subject subject,Callback[] callbacks)throws LoginException{
      GhidraPrincipal principal=GhidraPrincipal.getGhidraPrincipal(subject);
      String name=principal==null?null:principal.getName();
      if(name==null||!UserManager.isValidUserName(name)||OWNER.equals(name))throw new LoginException("invalid user name "+name);
      if(granted.contains(name))return name;
      try{
        synchronized(mgr){
          if(!users.isValidUser(name))users.addUser(name);
          for(Repository repository:repositories().values())grant(repository,name);
        }
        granted.add(name);
      }catch(Exception e){throw new LoginException(e.toString());}
      return name;
    }
    public Callback[] getAuthenticationCallbacks(){return null;}
    public boolean anonymousCallbacksAllowed(){return false;}
    public boolean isNameCallbackAllowed(){return false;}
  }
}
