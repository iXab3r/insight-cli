package ghidra.server;

import ghidra.framework.remote.GhidraPrincipal;
import ghidra.framework.remote.User;
import ghidra.server.remote.GhidraServer;
import ghidra.server.security.AuthenticationModule;
import ghidra.util.exception.DuplicateFileException;
import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.lang.reflect.Field;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CountDownLatch;
import javax.security.auth.Subject;
import javax.security.auth.callback.Callback;
import javax.security.auth.login.LoginException;

/**
 * Hub-owned Ghidra Server without authentication (docs/HUB.md, Identity). Every client name is provisioned on first
 * login and gets write access to every repository. Line protocol: stdin "create <repository>"; stdout lines prefixed
 * "INSIGHT-HUB " (ready, clients <n>, created <name>, failed <name> <reason>). The JVM exits when stdin closes, so a
 * killed hub never leaves an orphaned server.
 */
public class InsightHubServer {
  static final String OWNER="insight-hub";
  static RepositoryManager mgr;
  static final CountDownLatch ready=new CountDownLatch(1);

  static Object get(Object o,Class<?> c,String f)throws Exception{Field x=c.getDeclaredField(f);x.setAccessible(true);return x.get(o);}
  static void set(Object o,Class<?> c,String f,Object v)throws Exception{Field x=c.getDeclaredField(f);x.setAccessible(true);x.set(o,v);}
  static synchronized void say(String line){System.out.println("INSIGHT-HUB "+line);System.out.flush();}

  public static void main(String[] a)throws Exception{
    if(a.length!=3)throw new IllegalArgumentException("usage: InsightHubServer <root> <port> <address>");
    Thread input=new Thread(InsightHubServer::commands,"insight-hub-stdin");input.setDaemon(true);input.start();
    GhidraServer.main(new String[]{"-i",a[2],"-ip",a[2],"-p"+a[1],a[0]});
    GhidraServer server=(GhidraServer)get(null,GhidraServer.class,"server");
    mgr=(RepositoryManager)get(server,GhidraServer.class,"mgr");
    set(server,GhidraServer.class,"authModule",new Open());
    ready.countDown();
    say("ready");
    Thread clients=new Thread(InsightHubServer::clients,"insight-hub-clients");clients.setDaemon(true);clients.start();
  }

  /** Reads commands until the hub closes the pipe, then stops the JVM. */
  static void commands(){
    try(BufferedReader in=new BufferedReader(new InputStreamReader(System.in,StandardCharsets.UTF_8))){
      for(String line;(line=in.readLine())!=null;){
        if(!line.startsWith("create "))continue;
        String name=line.substring(7).trim();
        try{ready.await();create(name);say("created "+name);}
        catch(Exception e){say("failed "+name+" "+String.valueOf(e.getMessage()).replace('\n',' '));}
      }
    }catch(Exception ignored){}
    System.exit(0);
  }

  static void create(String name)throws Exception{
    synchronized(mgr){
      UserManager users=mgr.getUserManager();
      if(!users.isValidUser(OWNER))users.addUser(OWNER);
      Repository repository;
      try{repository=mgr.createRepository(OWNER,name);}catch(DuplicateFileException e){repository=mgr.getRepository(name);}
      for(String user:users.getUsers())grant(repository,user);
    }
  }

  static void grant(Repository repository,String user)throws Exception{
    if(OWNER.equals(user))return;
    User current=repository.getUser(user);
    if(current==null||current.isReadOnly())repository.setUserPermission(user,User.WRITE);
  }

  /** Connected clients are the server handles of the repository manager. */
  @SuppressWarnings("unchecked")
  static void clients(){
    int last=-1;
    while(true){
      try{
        List<Object> handles=(List<Object>)get(mgr,RepositoryManager.class,"handleList");
        int count;synchronized(handles){count=handles.size();}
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
      try{
        synchronized(mgr){
          if(!users.isValidUser(name))users.addUser(name);
          @SuppressWarnings("unchecked") Map<String,Repository> repositories=(Map<String,Repository>)get(mgr,RepositoryManager.class,"repositoryMap");
          for(Repository repository:repositories.values())grant(repository,name);
        }
      }catch(Exception e){throw new LoginException(e.toString());}
      return name;
    }
    public Callback[] getAuthenticationCallbacks(){return null;}
    public boolean anonymousCallbacksAllowed(){return false;}
    public boolean isNameCallbackAllowed(){return false;}
  }
}
