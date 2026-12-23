package authanalyzer;

import java.awt.BorderLayout;
import java.awt.Color;
import java.awt.Component;
import java.awt.Desktop;
import java.awt.Dimension;
import java.awt.FlowLayout;
import java.awt.Frame;
import java.awt.Graphics;
import java.awt.Graphics2D;
import java.awt.GraphicsConfiguration;
import java.awt.GraphicsDevice;
import java.awt.GraphicsEnvironment;
import java.awt.GridBagConstraints;
import java.awt.GridBagLayout;
import java.awt.GridLayout;
import java.awt.Insets;
import java.awt.RenderingHints;
import java.awt.event.FocusAdapter;
import java.awt.event.FocusEvent;
import java.awt.event.FocusListener;
import java.awt.event.MouseAdapter;
import java.awt.event.MouseEvent;
import java.awt.event.WindowAdapter;
import java.awt.event.WindowEvent;
import java.io.File;
import java.io.FileWriter;
import java.io.OutputStream;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.URI;
import java.net.URL;
import java.net.URLDecoder;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.Collections;
import java.util.Date;
import java.util.EnumSet;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.LinkedList;
import java.util.List;
import java.util.Map;
import java.util.Scanner;
import java.util.concurrent.Executors;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.function.Consumer;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Stream;

import javax.swing.BorderFactory;
import javax.swing.Box;
import javax.swing.BoxLayout;
import javax.swing.Box;
import javax.swing.ButtonGroup;
import javax.swing.ImageIcon;
import javax.swing.JButton;
import javax.swing.JCheckBox;
import javax.swing.JDialog;
import javax.swing.JEditorPane;
import javax.swing.JFileChooser;
import javax.swing.JFrame;
import javax.swing.JLabel;
import javax.swing.JMenu;
import javax.swing.JMenuBar;
import javax.swing.JMenuItem;
import javax.swing.JOptionPane;
import javax.swing.JPanel;
import javax.swing.JPopupMenu;
import javax.swing.JRadioButton;
import javax.swing.JScrollPane;
import javax.swing.JSeparator;
import javax.swing.JComboBox;
import javax.swing.JSpinner;
import javax.swing.JSplitPane;
import javax.swing.JToolTip;
import javax.swing.JTabbedPane;
import javax.swing.JTable;
import javax.swing.JTextArea;
import javax.swing.JTextField;
import javax.swing.JToggleButton;
import javax.swing.ListSelectionModel;
import javax.swing.LookAndFeel;
import javax.swing.RowFilter;
import javax.swing.RowSorter;
import javax.swing.SortOrder;
import javax.swing.SpinnerNumberModel;
import javax.swing.SwingConstants;
import javax.swing.WindowConstants;
import javax.swing.SwingUtilities;
import javax.swing.Timer;
import javax.swing.UIManager;
import javax.swing.border.CompoundBorder;
import javax.swing.border.EmptyBorder;
import javax.swing.border.LineBorder;
import javax.swing.event.ListSelectionEvent;
import javax.swing.event.ListSelectionListener;
import javax.swing.event.RowSorterEvent;
import javax.swing.event.RowSorterListener;
import javax.swing.table.AbstractTableModel;
import javax.swing.table.DefaultTableCellRenderer;
import javax.swing.table.TableRowSorter;

import opensuite.core.ExtensionHooks;
import opensuite.core.HttpClient;
import opensuite.core.HttpMessage;
import opensuite.core.HttpService;
import opensuite.core.LogEntry;
import opensuite.core.MessageStore;
import opensuite.core.Scope;
import opensuite.core.Settings;
import opensuite.core.SuiteContext;
import opensuite.core.ToolModule;
import opensuite.ui.MessageEditor;

public class AuthAnalyzer implements ToolModule {

	static final String VERSION = "1.1.14";
	static final String EXTENSION_NAME = "Auth Analyzer";
	static final String URL_GITHUB_PARAMETER_HELP = "https://github.com/simioni87/auth_analyzer/blob/main/README.md#parameter-extraction";
	static final String URL_GITHUB_ISSUE = "https://github.com/simioni87/auth_analyzer/issues/new";
	static final String URL_GITHUB_README = "https://github.com/simioni87/auth_analyzer/blob/main/README.md";
	static final String INSERTION_POINT_IDENTIFIER = "$$";

	static SuiteContext ctx;
	static AuthAnalyzer INSTANCE;
	static final Config CONFIG = new Config();
	final MainPanel mainPanel = new MainPanel();

	public AuthAnalyzer() {
		INSTANCE = this;
	}

	@Override
	public String name() {
		return "auth analyzer";
	}

	@Override
	public ToolModule.Tab[] tabs() {
		return new ToolModule.Tab[] { new ToolModule.Tab(EXTENSION_NAME, mainPanel) };
	}

	@Override
	public JMenu[] menus() {
		return new JMenu[] { new ExtensionMenu() };
	}

	@Override
	public void init(SuiteContext context) {
		ctx = context;
		ctx.registerMenuItems(mc -> buildMenuItems(mc));
		ctx.registerTrafficHandler(trafficHandler);
		CONFIG.setSettings(ctx.settings());
		CONFIG.pendingPanel = mainPanel;
		mainPanel.configurationPanel.loadAutoStoredData();
	}

	@Override
	public void shutdown() {
		try {
			mainPanel.configurationPanel.createSessionObjects(false);
			DataStorageProvider.saveSetup();
		} catch (Exception e) {
		}
		CONFIG.stop();
	}

	List<ExtensionHooks.MenuItem> buildMenuItems(ExtensionHooks.MenuContext mc) {
		return new ContextMenuController(mainPanel.configurationPanel).menuItems(mc);
	}

	/**
	 * The suite hands every request and response it sends to this handler; the
	 * extension analyzes the exchanges that already have a response, which is
	 * where a bypass status can be worked out. Returning null leaves the
	 * message exactly as the suite gave it.
	 */
	private final ExtensionHooks.TrafficHandler trafficHandler = new ExtensionHooks.TrafficHandler() {
		@Override
		public HttpMessage response(String tool, HttpService service, HttpMessage request, HttpMessage response) {
			if (request != null && response != null) {
				handleTraffic(tool, service, request, response);
			}
			return null;
		}
	};

	void handleTraffic(String tool, HttpService service, HttpMessage request, HttpMessage response) {
		if (CONFIG.isRunning() && !isFiltered(tool, service, request, response)) {
			CONFIG.performAuthAnalyzerRequest(new Msg(service, request.raw(), response.raw()));
		}
	}

	boolean isFiltered(String tool, HttpService service, HttpMessage request, HttpMessage response) {
		ReqInfo requestInfo = Http.analyzeRequest(request.raw());
		RespInfo responseInfo = null;
		if (response != null) {
			responseInfo = Http.analyzeResponse(response.raw());
		}
		for (int i = 0; i < CONFIG.getRequestFilterList().size(); i++) {
			RequestFilter filter = CONFIG.getRequestFilterAt(i);
			if (filter.filterRequest(tool, service, requestInfo, responseInfo)) {
				return true;
			}
		}
		return false;
	}

	static final class Msg {
		final HttpService service;
		final byte[] request;
		final byte[] response;

		Msg(HttpService service, byte[] request, byte[] response) {
			this.service = service;
			this.request = request;
			this.response = response;
		}

		static Msg of(HttpService service, byte[] request, byte[] response) {
			return new Msg(service, request, response);
		}

		static Msg ofEntry(LogEntry entry) {
			LogEntry e = entry.materialise();
			return new Msg(e.service(), e.request() == null ? null : e.request().raw(),
					e.response() == null ? null : e.response().raw());
		}
	}

	enum Bypass {
		SAME("SAME"), SIMILAR("SIMILAR"), DIFFERENT("DIFFERENT"), NA("N/A");

		final String name;

		Bypass(String name) {
			this.name = name;
		}

		@Override
		public String toString() {
			return name;
		}

		String getName() {
			return name;
		}
	}

	enum TokenLocation {
		PATH("Path"), COOKIE("Cookie"), URL("URL (GET Parameter)"), BODY("Body (URL-Encoded / Multipart)"), JSON(
				"Body (JSON)");

		final String name;

		TokenLocation(String name) {
			this.name = name;
		}

		String getName() {
			return name;
		}
	}

	enum AutoExtractLocation {
		COOKIE("Cookie"), HTML("HTML Document"), JSON("JSON Object");

		final String name;

		AutoExtractLocation(String name) {
			this.name = name;
		}

		String getName() {
			return name;
		}

		static EnumSet<AutoExtractLocation> defaultSet() {
			return EnumSet.of(COOKIE, HTML, JSON);
		}
	}

	enum FromToExtractLocation {
		HEADER("Response Header"), BODY("Response Body"), ALL("All Responses (incl. Binary)"), HTML(
				"HTML Document"), JSON("JSON Object"), XML("XML Document"), TEXT("Plain Text"), SCRIPT(
						"Script"), CSS("CSS");

		final String name;

		FromToExtractLocation(String name) {
			this.name = name;
		}

		String getName() {
			return name;
		}

		static EnumSet<FromToExtractLocation> defaultSet() {
			return EnumSet.of(HEADER, BODY, HTML, JSON, XML, TEXT);
		}
	}

	static final class TokenPriority {
		int priority = 0;

		int getPriority() {
			return priority;
		}

		void setPriority(int priority) {
			this.priority = priority;
		}
	}

	static final class MatchAndReplace {
		final String match;
		final String replace;

		MatchAndReplace(String match, String replace) {
			this.match = match;
			this.replace = replace;
		}

		String getMatch() {
			return match;
		}

		String getReplace() {
			return replace;
		}
	}

	static final class Token {
		private final String name;
		private String value;
		private final String extractName;
		private final String grepFromString;
		private final String grepToString;
		private final boolean remove;
		private final boolean autoExtract;
		private final boolean staticValue;
		private final boolean fromToString;
		private final boolean promptForInput;
		private Msg requestResponse = null;
		private int priority = 0;
		private final EnumSet<TokenLocation> tokenLocationSet;
		private final EnumSet<AutoExtractLocation> autoExtractLocationSet;
		private final EnumSet<FromToExtractLocation> fromToExtractLocationSet;
		private final boolean caseSensitiveTokenName;
		private final boolean addIfNotExists;
		private final boolean urlEncoded;
		private boolean urlDecoded;
		private String aliases = "";

		Token(TokenBuilder builder) {
			this.name = builder.name;
			this.value = builder.value;
			this.extractName = builder.extractName;
			this.grepFromString = builder.grepFromString;
			this.grepToString = builder.grepToString;
			this.remove = builder.remove;
			this.autoExtract = builder.autoExtract;
			this.staticValue = builder.staticValue;
			this.fromToString = builder.fromToString;
			this.promptForInput = builder.promptForInput;
			this.tokenLocationSet = builder.tokenLocationSet;
			this.autoExtractLocationSet = builder.autoExtractLocationSet;
			this.fromToExtractLocationSet = builder.fromToExtractLocationSet;
			this.caseSensitiveTokenName = builder.caseSensitiveTokenName;
			this.addIfNotExists = builder.addIfNotExists;
			this.urlEncoded = builder.urlEncoded;
			this.urlDecoded = builder.urlDecoded;
			this.aliases = builder.aliases;
		}

		String getName() {
			return name;
		}

		String getUrlEncodedName() {
			return urlEncode(name);
		}

		String getValue() {
			if (urlEncoded && value != null) {
				return urlEncode(value);
			}
			if (urlDecoded && value != null) {
				return urlDecode(value);
			}
			return value;
		}

		void setValue(String value) {
			this.value = value;
		}

		String getAliases() {
			return aliases;
		}

		void setAliases(String aliases) {
			this.aliases = aliases;
		}

		String getExtractName() {
			return extractName;
		}

		String getGrepFromString() {
			return grepFromString;
		}

		String getGrepToString() {
			return grepToString;
		}

		boolean isRemove() {
			return remove;
		}

		boolean isAutoExtract() {
			return autoExtract;
		}

		boolean isStaticValue() {
			return staticValue;
		}

		boolean isFromToString() {
			return fromToString;
		}

		boolean isPromptForInput() {
			return promptForInput;
		}

		String getHeaderInsertionPointName() {
			return INSERTION_POINT_IDENTIFIER + name + INSERTION_POINT_IDENTIFIER;
		}

		boolean doReplaceAtLocation(TokenLocation location) {
			return tokenLocationSet.contains(location);
		}

		boolean doAutoExtractAtLocation(AutoExtractLocation location) {
			return autoExtractLocationSet.contains(location);
		}

		boolean doFromToExtractAtLocation(FromToExtractLocation location) {
			return fromToExtractLocationSet.contains(location);
		}

		EnumSet<TokenLocation> getTokenLocationSet() {
			return tokenLocationSet;
		}

		EnumSet<AutoExtractLocation> getAutoExtractLocationSet() {
			return autoExtractLocationSet;
		}

		EnumSet<FromToExtractLocation> getFromToExtractLocationSet() {
			return fromToExtractLocationSet;
		}

		boolean isCaseSensitiveTokenName() {
			return caseSensitiveTokenName;
		}

		boolean isAddIfNotExists() {
			return addIfNotExists;
		}

		boolean isUrlEncoded() {
			return urlEncoded;
		}

		boolean isUrlDecoded() {
			return urlDecoded;
		}

		Msg getRequestResponse() {
			return requestResponse;
		}

		void setRequestResponse(Msg requestResponse) {
			this.requestResponse = requestResponse;
		}

		int getPriority() {
			return priority;
		}

		void setPriority(int priority) {
			this.priority = priority;
		}

		String sortString() {
			return "" + autoExtract + staticValue + fromToString + promptForInput + name;
		}
	}

	static final class TokenBuilder {
		private String name = null;
		private String value = null;
		private String extractName = null;
		private String grepFromString = null;
		private String grepToString = null;
		private boolean remove = false;
		private boolean autoExtract = false;
		private boolean staticValue = false;
		private boolean fromToString = false;
		private boolean promptForInput = false;
		private EnumSet<TokenLocation> tokenLocationSet = EnumSet.allOf(TokenLocation.class);
		private EnumSet<AutoExtractLocation> autoExtractLocationSet = AutoExtractLocation.defaultSet();
		private EnumSet<FromToExtractLocation> fromToExtractLocationSet = FromToExtractLocation.defaultSet();
		private boolean caseSensitiveTokenName = true;
		private boolean addIfNotExists = false;
		private boolean urlEncoded = true;
		private boolean urlDecoded = false;
		private String aliases = "";

		Token build() {
			return new Token(this);
		}

		TokenBuilder setName(String name) {
			this.name = name;
			return this;
		}

		TokenBuilder setValue(String value) {
			this.value = value;
			return this;
		}

		TokenBuilder setAliases(String aliases) {
			this.aliases = aliases;
			return this;
		}

		TokenBuilder setExtractName(String extractName) {
			this.extractName = extractName;
			return this;
		}

		TokenBuilder setGrepFromString(String grepFromString) {
			this.grepFromString = grepFromString;
			return this;
		}

		TokenBuilder setGrepToString(String grepToString) {
			this.grepToString = grepToString;
			return this;
		}

		TokenBuilder setIsRemove(boolean remove) {
			this.remove = remove;
			return this;
		}

		TokenBuilder setIsAutoExtract(boolean autoExtract) {
			this.autoExtract = autoExtract;
			return this;
		}

		TokenBuilder setIsStaticValue(boolean staticValue) {
			this.staticValue = staticValue;
			return this;
		}

		TokenBuilder setIsFromToString(boolean fromToString) {
			this.fromToString = fromToString;
			return this;
		}

		TokenBuilder setIsPromptForInput(boolean promptForInput) {
			this.promptForInput = promptForInput;
			return this;
		}

		TokenBuilder setTokenLocationSet(EnumSet<TokenLocation> set) {
			this.tokenLocationSet = set;
			return this;
		}

		TokenBuilder setAutoExtractLocationSet(EnumSet<AutoExtractLocation> set) {
			this.autoExtractLocationSet = set;
			return this;
		}

		TokenBuilder setFromToExtractLocationSet(EnumSet<FromToExtractLocation> set) {
			this.fromToExtractLocationSet = set;
			return this;
		}

		TokenBuilder setIsCaseSensitiveTokenName(boolean caseSensitiveTokenName) {
			this.caseSensitiveTokenName = caseSensitiveTokenName;
			return this;
		}

		TokenBuilder setIsAddIfNotExists(boolean addIfNotExists) {
			this.addIfNotExists = addIfNotExists;
			return this;
		}

		TokenBuilder setIsUrlEncoded(boolean urlEncoded) {
			this.urlEncoded = urlEncoded;
			return this;
		}

		TokenBuilder setIsUrlDecoded(boolean urlDecoded) {
			this.urlDecoded = urlDecoded;
			return this;
		}
	}

	static final class AnalyzerRequestResponse {
		final Msg requestResponse;
		final Bypass status;
		final String infoText;
		final int statusCode;
		final int responseContentLength;

		AnalyzerRequestResponse(Msg requestResponse, Bypass status, String infoText, int statusCode,
				int responseContentLength) {
			this.requestResponse = requestResponse;
			this.status = status;
			this.infoText = infoText;
			this.statusCode = statusCode;
			this.responseContentLength = responseContentLength;
		}

		Msg getRequestResponse() {
			return requestResponse;
		}

		Bypass getStatus() {
			return status;
		}

		String getInfoText() {
			return infoText;
		}

		int getStatusCode() {
			return statusCode;
		}

		int getResponseContentLength() {
			return responseContentLength;
		}
	}

	static final class OriginalRequestResponse implements Comparable<OriginalRequestResponse> {
		final int id;
		final Msg requestResponse;
		final String method;
		final String host;
		final String url;
		final String infoText;
		private String comment = "";
		final int statusCode;
		final int responseContentLength;
		private boolean marked = false;

		OriginalRequestResponse(int id, Msg requestResponse, String method, String url, String infoText,
				int statusCode, int responseContentLength) {
			this.id = id;
			this.requestResponse = requestResponse;
			this.method = method;
			this.host = requestResponse.service.host();
			this.url = url;
			this.infoText = infoText;
			this.statusCode = statusCode;
			this.responseContentLength = responseContentLength;
		}

		String getEndpoint() {
			return method + host + url;
		}

		int getId() {
			return id;
		}

		Msg getRequestResponse() {
			return requestResponse;
		}

		String getMethod() {
			return method;
		}

		String getHost() {
			return host;
		}

		String getUrl() {
			return url;
		}

		boolean isMarked() {
			return marked;
		}

		void setMarked(boolean marked) {
			this.marked = marked;
		}

		String getInfoText() {
			return infoText;
		}

		@Override
		public int compareTo(OriginalRequestResponse o) {
			return Integer.valueOf(getId()).compareTo(o.getId());
		}

		int getStatusCode() {
			return statusCode;
		}

		int getResponseContentLength() {
			return responseContentLength;
		}

		void setComment(String comment) {
			this.comment = comment;
		}

		String getComment() {
			return comment;
		}
	}

	static String urlEncode(String s) {
		try {
			return URLEncoder.encode(s, StandardCharsets.UTF_8.toString());
		} catch (Exception e) {
			return s;
		}
	}

	static String urlDecode(String s) {
		try {
			return URLDecoder.decode(s, StandardCharsets.UTF_8.toString());
		} catch (Exception e) {
			return s;
		}
	}

	static final class Setting {

		static final String DELIMITER = ",";

		enum Type {
			ARRAY, STRING, INTEGER, BOOLEAN
		}

		static Settings settings = new Settings();

		enum Item {
			AUTOSET_PARAM_STATIC_PATTERNS("token,code,user,mail,pass,key,csrf,xsrf", Type.ARRAY,
					"Static Patterns (for Automatically Set Parameters)", null),
			AUTOSET_PARAM_DYNAMIC_PATTERNS("viewstate,eventvalidation,requestverificationtoken", Type.ARRAY,
					"Dynamic Patterns (for Automatically Set Parameters)", null),
			NUMBER_OF_THREADS("5", Type.INTEGER, "Number of Threads (for Request Processing)", new Range(1, 50)),
			DELAY_BETWEEN_REQUESTS("0", Type.INTEGER, "Delay between Requests in Milliseconds", new Range(0, 60000)),
			ONLY_ONE_THREAD_IF_PROMT_FOR_INPUT("true", Type.BOOLEAN,
					"One Thread if a Prompt for Input Parameter is present", null),
			APPLY_FILTER_ON_MANUAL_REPEAT("false", Type.BOOLEAN, "Apply Filters on Manual Request Repetition", null),
			STATUS_SAME_RESPONSE_CODE("true", Type.BOOLEAN, "Respect Response Code to flag with Status SAME", null),
			STATUS_SIMILAR_RESPONSE_CODE("true", Type.BOOLEAN,
					"(Condition 1) Respect Response Code to flag with Status SIMILAR", null),
			STATUS_SIMILAR_RESPONSE_LENGTH("5", Type.INTEGER,
					"(Condition 2) Deviation of Content-Length in percent to flag with Status SIMILAR",
					new Range(1, 100));

			final String defaultValue;
			final Type type;
			final String description;
			final Range range;

			Item(String defaultValue, Type type, String description, Range range) {
				this.defaultValue = defaultValue;
				this.type = type;
				this.description = description;
				this.range = range;
			}

			String getDefaultValue() {
				return defaultValue;
			}

			Type getType() {
				return type;
			}

			String getDescription() {
				return description;
			}

			Range getRange() {
				return range;
			}
		}

		static String[] getValueAsArray(Item settingItem) {
			String value = getPersistentSetting(settingItem.toString());
			if (value == null) {
				value = settingItem.defaultValue;
			}
			if (settingItem.getType() == Type.ARRAY) {
				String[] values = value.split(DELIMITER);
				for (int i = 0; i < values.length; i++) {
					values[i] = values[i].trim();
				}
				return values;
			}
			return new String[] {};
		}

		static boolean getValueAsBoolean(Item settingItem) {
			String value = getPersistentSetting(settingItem.toString());
			if (value == null) {
				value = settingItem.defaultValue;
			}
			if (settingItem.getType() == Type.BOOLEAN) {
				return Boolean.parseBoolean(value);
			}
			return false;
		}

		static int getValueAsInteger(Item settingItem) {
			String value = getPersistentSetting(settingItem.toString());
			if (value == null) {
				value = settingItem.defaultValue;
			}
			try {
				if (settingItem.getType() == Type.INTEGER) {
					return Integer.parseInt(value);
				}
			} catch (Exception e) {
			}
			try {
				return Integer.parseInt(settingItem.defaultValue);
			} catch (Exception e) {
				return -1;
			}
		}

		static String getValueAsString(Item settingItem) {
			String value = getPersistentSetting(settingItem.toString());
			if (value == null) {
				value = settingItem.getDefaultValue();
			}
			return value;
		}

		static void setValue(Item settingItem, String value) {
			settings.set("authanalyzer.setting." + settingItem.toString(), value);
		}

		private static String getPersistentSetting(String name) {
			return settings.get("authanalyzer.setting." + name, null);
		}
	}

	static final class Range {
		final int minimum;
		final int maximum;

		Range(int minimum, int maximum) {
			this.minimum = minimum;
			this.maximum = maximum;
		}

		int getMinimum() {
			return minimum;
		}

		int getMaximum() {
			return maximum;
		}
	}

	static final class Session {
		private final String name;
		private String headersToReplace;
		private String headersToRemove;
		private boolean removeHeaders;
		private boolean filterRequestsWithSameHeader;
		private boolean restrictToScope = false;
		private boolean testCors = false;
		private String scopeProtocol;
		private String scopeHost;
		private String scopePath;
		private final HashMap<Integer, AnalyzerRequestResponse> requestResponseMap = new HashMap<>();
		private ArrayList<Token> tokens = new ArrayList<>();
		private ArrayList<MatchAndReplace> matchAndReplaceList = new ArrayList<>();
		final StatusPanel statusPanel = new StatusPanel();

		Session(String name, String headersToReplace, boolean removeHeaders, String headersToRemove,
				boolean filterRequestsWithSameHeader, boolean restrictToScope, URL scopeUrl, boolean testCors,
				ArrayList<Token> tokens, ArrayList<MatchAndReplace> matchAndReplaceList) {
			this.name = name;
			this.removeHeaders = removeHeaders;
			this.headersToReplace = headersToReplace;
			this.filterRequestsWithSameHeader = filterRequestsWithSameHeader;
			this.setRestrictToScope(restrictToScope);
			this.setTestCors(testCors);
			this.headersToRemove = headersToRemove;
			this.setScopeUrl(scopeUrl);
			this.setTokens(tokens);
			this.matchAndReplaceList = matchAndReplaceList;
		}

		String getName() {
			return name;
		}

		String getHeadersToReplace() {
			return headersToReplace;
		}

		void setHeadersToReplace(String headersToReplace) {
			this.headersToReplace = headersToReplace;
		}

		HashMap<Integer, AnalyzerRequestResponse> getRequestResponseMap() {
			return requestResponseMap;
		}

		void putRequestResponse(int key, AnalyzerRequestResponse requestResponse) {
			requestResponseMap.put(key, requestResponse);
		}

		void clearRequestResponseMap() {
			requestResponseMap.clear();
		}

		boolean isFilterRequestsWithSameHeader() {
			return filterRequestsWithSameHeader;
		}

		void setFilterRequestsWithSameHeader(boolean filterRequestsWithSameHeader) {
			this.filterRequestsWithSameHeader = filterRequestsWithSameHeader;
		}

		StatusPanel getStatusPanel() {
			return statusPanel;
		}

		ArrayList<Token> getTokens() {
			return tokens;
		}

		void setTokens(ArrayList<Token> tokens) {
			this.tokens = tokens;
		}

		Token getTokenByName(String tokenName) {
			for (Token token : tokens) {
				if (token.getName().equals(tokenName)) {
					return token;
				}
			}
			return null;
		}

		boolean isRestrictToScope() {
			return restrictToScope;
		}

		void setRestrictToScope(boolean restrictToScope) {
			this.restrictToScope = restrictToScope;
		}

		URL getScopeUrl() {
			try {
				if (scopeHost != null) {
					return new URL(scopeProtocol, scopeHost, -1, scopePath);
				}
			} catch (Exception e) {
			}
			return null;
		}

		String getScopeProtocol() {
			return scopeProtocol;
		}

		String getScopeHost() {
			return scopeHost;
		}

		String getScopePath() {
			return scopePath;
		}

		void setScopeUrl(URL scopeUrl) {
			if (scopeUrl != null) {
				this.scopeProtocol = scopeUrl.getProtocol();
				this.scopeHost = scopeUrl.getHost();
				this.scopePath = scopeUrl.getPath();
			} else {
				this.scopeProtocol = null;
				this.scopeHost = null;
				this.scopePath = null;
			}
		}

		boolean isRemoveHeaders() {
			return removeHeaders;
		}

		void setRemoveHeaders(boolean removeHeaders) {
			this.removeHeaders = removeHeaders;
		}

		String getHeadersToRemove() {
			return headersToRemove;
		}

		void setHeadersToRemove(String headersToRemove) {
			this.headersToRemove = headersToRemove;
		}

		boolean isTestCors() {
			return testCors;
		}

		void setTestCors(boolean testCors) {
			this.testCors = testCors;
		}

		ArrayList<MatchAndReplace> getMatchAndReplaceList() {
			return matchAndReplaceList;
		}

		void setMatchAndReplaceList(ArrayList<MatchAndReplace> matchAndReplaceList) {
			this.matchAndReplaceList = matchAndReplaceList;
		}
	}

	static final class Config {
		private final int POOL_SIZE_MIN = 1;
		final RequestController requestController = new RequestController();
		private ThreadPoolExecutor analyzerThreadExecutor = (ThreadPoolExecutor) Executors.newFixedThreadPool(1);
		private final ArrayList<RequestFilter> requestFilterList = new ArrayList<>();
		private final ArrayList<Session> sessions = new ArrayList<>();
		private RequestTableModel tableModel = null;
		private volatile boolean running = false;
		private volatile int mapId = 0;
		boolean respectResponseCodeForSameStatus = true;
		boolean respectResponseCodeForSimilarStatus = true;
		int deviationForSimilarStatus = 5;
		long delayBetweenRequestsInMilliseconds = 0;
		MainPanel pendingPanel = null;

		void setSettings(Settings settings) {
			Setting.settings = settings;
		}

		void performAuthAnalyzerRequest(Msg message) {
			analyzerThreadExecutor.execute(new Runnable() {
				@Override
				public void run() {
					updatePending();
					requestController.analyze(message);
					try {
						Thread.sleep(delayBetweenRequestsInMilliseconds);
					} catch (InterruptedException e) {
					}
				}
			});
			updatePending();
		}

		private void updatePending() {
			if (pendingPanel != null) {
				pendingPanel.centerPanel.updateAmountOfPendingRequests(analyzerThreadExecutor.getQueue().size());
			}
		}

		void stop() {
			setRunning(false);
		}

		boolean isRunning() {
			return running;
		}

		void setRunning(boolean running) {
			if (running) {
				respectResponseCodeForSameStatus = Setting.getValueAsBoolean(Setting.Item.STATUS_SAME_RESPONSE_CODE);
				respectResponseCodeForSimilarStatus = Setting
						.getValueAsBoolean(Setting.Item.STATUS_SIMILAR_RESPONSE_CODE);
				deviationForSimilarStatus = Setting.getValueAsInteger(Setting.Item.STATUS_SIMILAR_RESPONSE_LENGTH);
				delayBetweenRequestsInMilliseconds = Setting.getValueAsInteger(Setting.Item.DELAY_BETWEEN_REQUESTS);
				if (hasPromptForInput()
						&& Setting.getValueAsBoolean(Setting.Item.ONLY_ONE_THREAD_IF_PROMT_FOR_INPUT)) {
					analyzerThreadExecutor = (ThreadPoolExecutor) Executors.newFixedThreadPool(POOL_SIZE_MIN);
				} else {
					int numberOfThreads = Setting.getValueAsInteger(Setting.Item.NUMBER_OF_THREADS);
					analyzerThreadExecutor = (ThreadPoolExecutor) Executors.newFixedThreadPool(numberOfThreads);
				}
			} else {
				analyzerThreadExecutor.shutdownNow();
				if (pendingPanel != null) {
					pendingPanel.centerPanel.updateAmountOfPendingRequests(0);
				}
			}
			this.running = running;
		}

		private boolean hasPromptForInput() {
			for (Session session : sessions) {
				for (Token token : session.getTokens()) {
					if (token.isPromptForInput()) {
						return true;
					}
				}
			}
			return false;
		}

		void addRequestFilter(RequestFilter requestFilter) {
			requestFilterList.add(requestFilter);
		}

		ArrayList<RequestFilter> getRequestFilterList() {
			return requestFilterList;
		}

		RequestFilter getRequestFilterAt(int index) {
			return requestFilterList.get(index);
		}

		ArrayList<Session> getSessions() {
			return sessions;
		}

		void addSession(Session session) {
			sessions.add(session);
		}

		void clearSessionList() {
			sessions.clear();
		}

		int getNextMapId() {
			mapId++;
			return mapId;
		}

		Session getSessionByName(String name) {
			for (Session session : sessions) {
				if (session.getName().equals(name)) {
					return session;
				}
			}
			return null;
		}

		RequestTableModel getTableModel() {
			return tableModel;
		}

		void setTableModel(RequestTableModel tableModel) {
			this.tableModel = tableModel;
		}

		void clearSessionRequestMaps() {
			for (Session session : getSessions()) {
				session.clearRequestResponseMap();
			}
		}

		ThreadPoolExecutor getAnalyzerThreadExecutor() {
			return analyzerThreadExecutor;
		}

		RequestController getRequestController() {
			return requestController;
		}
	}

	static final int PARAM_URL = 0;
	static final int PARAM_BODY = 1;
	static final int PARAM_COOKIE = 2;
	static final int PARAM_MULTIPART = 3;
	static final int PARAM_XML = 4;
	static final int PARAM_JSON = 5;

	static final int CONTENT_TYPE_NONE = 0;
	static final int CONTENT_TYPE_UNKNOWN = -1;
	static final int CONTENT_TYPE_URL_ENCODED = 1;
	static final int CONTENT_TYPE_MULTIPART = 2;
	static final int CONTENT_TYPE_XML = 4;
	static final int CONTENT_TYPE_JSON = 3;

	static final class P {
		final String name;
		final String value;
		final int type;
		final int nameStart;
		final int nameEnd;
		final int valueStart;
		final int valueEnd;

		P(String name, String value, int type, int nameStart, int nameEnd, int valueStart, int valueEnd) {
			this.name = name;
			this.value = value;
			this.type = type;
			this.nameStart = nameStart;
			this.nameEnd = nameEnd;
			this.valueStart = valueStart;
			this.valueEnd = valueEnd;
		}

		String getName() {
			return name;
		}

		String getValue() {
			return value;
		}

		int getType() {
			return type;
		}
	}

	static final class ReqInfo {
		final String method;
		final String url;
		final String path;
		final String query;
		final String host;
		final String protocol;
		final int bodyOffset;
		final int contentType;
		final List<String> headers;
		final List<P> parameters;

		ReqInfo(String method, String url, String path, String query, String host, String protocol, int bodyOffset,
				int contentType, List<String> headers, List<P> parameters) {
			this.method = method;
			this.url = url;
			this.path = path;
			this.query = query;
			this.host = host;
			this.protocol = protocol;
			this.bodyOffset = bodyOffset;
			this.contentType = contentType;
			this.headers = headers;
			this.parameters = parameters;
		}

		String getMethod() {
			return method;
		}

		String getUrl() {
			return url;
		}

		String getPath() {
			return path;
		}

		String getQuery() {
			return query;
		}

		String getHost() {
			return host;
		}

		String getProtocol() {
			return protocol;
		}

		int getBodyOffset() {
			return bodyOffset;
		}

		int getContentType() {
			return contentType;
		}

		List<String> getHeaders() {
			return headers;
		}

		List<P> getParameters() {
			return parameters;
		}
	}

	static final class RespInfo {
		final int statusCode;
		final int bodyOffset;
		final String statedMimeType;
		final String inferredMimeType;
		final List<P> cookies;

		RespInfo(int statusCode, int bodyOffset, String statedMimeType, String inferredMimeType, List<P> cookies) {
			this.statusCode = statusCode;
			this.bodyOffset = bodyOffset;
			this.statedMimeType = statedMimeType;
			this.inferredMimeType = inferredMimeType;
			this.cookies = cookies;
		}

		int getStatusCode() {
			return statusCode;
		}

		int getBodyOffset() {
			return bodyOffset;
		}

		String getStatedMimeType() {
			return statedMimeType;
		}

		String getInferredMimeType() {
			return inferredMimeType;
		}

		List<P> getCookies() {
			return cookies;
		}
	}

	static final class Http {

		static byte[] buildHttpMessage(List<String> headers, byte[] body) {
			StringBuilder sb = new StringBuilder();
			for (int i = 0; i < headers.size(); i++) {
				sb.append(headers.get(i)).append("\r\n");
			}
			sb.append("\r\n");
			byte[] head = sb.toString().getBytes(StandardCharsets.ISO_8859_1);
			byte[] out = new byte[head.length + (body == null ? 0 : body.length)];
			System.arraycopy(head, 0, out, 0, head.length);
			if (body != null) {
				System.arraycopy(body, 0, out, head.length, body.length);
			}
			return out;
		}

		static int bodyOffset(byte[] message) {
			for (int i = 0; i < message.length - 1; i++) {
				if (message[i] == '\n') {
					if (i + 1 < message.length && message[i + 1] == '\n') {
						return i + 2;
					}
					if (i + 2 < message.length && message[i + 1] == '\r' && message[i + 2] == '\n') {
						return i + 3;
					}
				}
			}
			return message.length;
		}

		static List<String> headerLines(byte[] message) {
			int body = bodyOffset(message);
			String head = new String(message, 0, body, StandardCharsets.ISO_8859_1);
			List<String> lines = new ArrayList<>();
			for (String line : head.split("\r\n")) {
				lines.add(line);
			}
			if (!lines.isEmpty() && lines.get(lines.size() - 1).isEmpty()) {
				lines.remove(lines.size() - 1);
			}
			return lines;
		}

		static String headerValue(List<String> headers, String name) {
			for (int i = 1; i < headers.size(); i++) {
				String h = headers.get(i);
				int c = h.indexOf(':');
				if (c != -1 && h.substring(0, c).trim().equalsIgnoreCase(name)) {
					return h.substring(c + 1).trim();
				}
			}
			return "";
		}

		static ReqInfo analyzeRequest(byte[] request) {
			List<String> headers = headerLines(request);
			int bodyOffset = bodyOffset(request);
			String startLine = headers.isEmpty() ? "" : headers.get(0);
			String method = "";
			String target = "";
			String protocol = "https";
			int sp = startLine.indexOf(' ');
			if (sp != -1) {
				method = startLine.substring(0, sp);
				int sp2 = startLine.indexOf(' ', sp + 1);
				target = sp2 == -1 ? startLine.substring(sp + 1) : startLine.substring(sp + 1, sp2);
				if (sp2 != -1) {
					String version = startLine.substring(sp2 + 1).trim().toUpperCase();
					if (version.contains("HTTP/2.0")) {
						protocol = "https";
					}
				}
			}
			int q = target.indexOf('?');
			String pathWithParams = q == -1 ? target : target.substring(0, q);
			String query = q == -1 ? null : target.substring(q + 1);
			String host = headerValue(headers, "Host");
			int colon = host.lastIndexOf(':');
			if (colon > 0 && host.indexOf(']') == -1) {
				host = host.substring(0, colon);
			}
			String contentTypeHeader = headerValue(headers, "Content-Type");
			int contentType = CONTENT_TYPE_NONE;
			if (contentTypeHeader.isEmpty()) {
				contentType = CONTENT_TYPE_NONE;
			} else if (contentTypeHeader.toLowerCase().contains("application/json")) {
				contentType = CONTENT_TYPE_JSON;
			} else if (contentTypeHeader.toLowerCase().contains("multipart/form-data")) {
				contentType = CONTENT_TYPE_MULTIPART;
			} else if (contentTypeHeader.toLowerCase().contains("application/x-www-form-urlencoded")) {
				contentType = CONTENT_TYPE_URL_ENCODED;
			} else if (contentTypeHeader.toLowerCase().contains("xml")) {
				contentType = CONTENT_TYPE_XML;
			} else {
				contentType = CONTENT_TYPE_UNKNOWN;
			}
			List<P> parameters = new ArrayList<>();
			collectUrlParameters(target, startLine.indexOf(' ') + 1, parameters);
			List<Integer> lineStarts = new ArrayList<>();
			int linePos = 0;
			for (String line : headers) {
				lineStarts.add(linePos);
				linePos += line.length() + 2;
			}
			for (int i = 1; i < headers.size(); i++) {
				String h = headers.get(i);
				int c = h.indexOf(':');
				if (c != -1 && h.substring(0, c).trim().equalsIgnoreCase("Cookie")) {
					collectCookieParameters(h.substring(c + 1), lineStarts.get(i) + c + 1, parameters);
				}
			}
			if (bodyOffset < request.length && request.length > bodyOffset) {
				String bodyText = new String(request, bodyOffset, request.length - bodyOffset,
						StandardCharsets.ISO_8859_1);
				if (contentType == CONTENT_TYPE_URL_ENCODED) {
					collectBodyParameters(bodyText, bodyOffset, parameters);
				} else if (contentType == CONTENT_TYPE_MULTIPART) {
					collectMultipartParameters(contentTypeHeader, request, bodyOffset, parameters);
				} else if (contentType == CONTENT_TYPE_JSON) {
					collectJsonParameters(bodyText, bodyOffset, parameters);
				} else if (contentType == CONTENT_TYPE_XML) {
					collectXmlParameters(bodyText, bodyOffset, parameters);
				}
			}
			return new ReqInfo(method, target, pathWithParams, query, host, protocol, bodyOffset, contentType, headers,
					parameters);
		}

		static void collectUrlParameters(String target, int base, List<P> parameters) {
			int q = target.indexOf('?');
			if (q == -1) {
				return;
			}
			collectPairParameters(target.substring(q + 1), base + q + 1, PARAM_URL, parameters);
		}

		static void collectPairParameters(String s, int base, int type, List<P> parameters) {
			int pos = 0;
			while (pos <= s.length()) {
				int amp = s.indexOf('&', pos);
				if (amp == pos) {
					pos++;
					continue;
				}
				int end = amp == -1 ? s.length() : amp;
				if (end > pos) {
					String pair = s.substring(pos, end);
					int eq = pair.indexOf('=');
					if (eq != -1) {
						parameters.add(new P(pair.substring(0, eq), pair.substring(eq + 1), type, base + pos,
								base + pos + eq, base + pos + eq + 1, base + end));
					} else {
						parameters.add(new P(pair, "", type, base + pos, base + end, base + end, base + end));
					}
				}
				if (amp == -1) {
					break;
				}
				pos = amp + 1;
			}
		}

		static void collectCookieParameters(String cookieHeader, int base, List<P> parameters) {
			int pos = 0;
			while (pos <= cookieHeader.length()) {
				int semi = cookieHeader.indexOf(';', pos);
				int end = semi == -1 ? cookieHeader.length() : semi;
				if (end > pos) {
					String pair = cookieHeader.substring(pos, end).trim();
					int eq = pair.indexOf('=');
					int lead = cookieHeader.substring(pos, end).indexOf(pair);
					int pairStart = base + pos + lead;
					if (eq != -1) {
						parameters.add(new P(pair.substring(0, eq), pair.substring(eq + 1), PARAM_COOKIE, pairStart,
								pairStart + eq, pairStart + eq + 1, pairStart + pair.length()));
					} else {
						parameters.add(
								new P(pair, "", PARAM_COOKIE, pairStart, pairStart + pair.length(),
										pairStart + pair.length(), pairStart + pair.length()));
					}
				}
				if (semi == -1) {
					break;
				}
				pos = semi + 1;
			}
		}

		static void collectBodyParameters(String bodyText, int base, List<P> parameters) {
			collectPairParameters(bodyText, base, PARAM_BODY, parameters);
		}

		static void collectMultipartParameters(String contentTypeHeader, byte[] request, int bodyOffset,
				List<P> parameters) {
			String bodyText = new String(request, bodyOffset, request.length - bodyOffset,
					StandardCharsets.ISO_8859_1);
			Matcher bm = Pattern.compile("boundary=(?:\"([^\"]+)\"|([^;\\s]+))").matcher(contentTypeHeader);
			if (!bm.find()) {
				return;
			}
			String boundary = bm.group(1) != null ? bm.group(1) : bm.group(2);
			String delimiter = "--" + boundary;
			int pos = bodyText.indexOf(delimiter);
			while (pos != -1) {
				int lineEnd = bodyText.indexOf("\r\n", pos);
				if (lineEnd == -1) {
					break;
				}
				int next = bodyText.indexOf(delimiter, lineEnd);
				String part = bodyText.substring(lineEnd + 2, next == -1 ? bodyText.length() : next);
				Matcher nm = Pattern.compile("name=\"([^\"]*)\"").matcher(part);
				if (nm.find()) {
					int nameStart = bodyOffset + lineEnd + 2 + nm.start(1);
					String name = nm.group(1);
					int cdEnd = part.indexOf("\r\n\r\n");
					if (cdEnd != -1) {
						int valueStart = bodyOffset + lineEnd + 2 + cdEnd + 4;
						int valueEnd = valueStart
								+ (part.length() - cdEnd - 4 - (part.endsWith("\r\n") ? 2 : 0));
						valueEnd = Math.min(valueEnd, request.length);
						parameters.add(new P(name, new String(request, valueStart, Math.max(0, valueEnd - valueStart),
								StandardCharsets.ISO_8859_1), PARAM_BODY, nameStart, nameStart + name.length(),
								valueStart, valueEnd));
					}
				}
				if (next == -1) {
					break;
				}
				pos = next;
			}
		}

		static void collectJsonParameters(String bodyText, int base, List<P> parameters) {
			try {
				Json json = Json.parse(bodyText);
				if (json != null && json.kind == Json.OBJ) {
					for (Map.Entry<String, Json> e : json.members.entrySet()) {
						parameters.add(new P(e.getKey(), e.getValue().rawSpan(), PARAM_JSON, base, base, base, base));
					}
				}
			} catch (Exception e) {
			}
		}

		static void collectXmlParameters(String bodyText, int base, List<P> parameters) {
			Matcher m = Pattern.compile("<([^<>\\s]+)>([^<>]*)</\\1>").matcher(bodyText);
			while (m.find()) {
				parameters.add(new P(m.group(1), m.group(2), PARAM_XML, base + m.start(1), base + m.end(1),
						base + m.start(2), base + m.end(2)));
			}
		}

		static RespInfo analyzeResponse(byte[] response) {
			List<String> headers = headerLines(response);
			int bodyOffset = bodyOffset(response);
			int statusCode = -1;
			String startLine = headers.isEmpty() ? "" : headers.get(0);
			String[] parts = startLine.split(" ");
			if (parts.length >= 2) {
				try {
					statusCode = Integer.parseInt(parts[1]);
				} catch (Exception e) {
				}
			}
			String contentTypeHeader = headerValue(headers, "Content-Type");
			String stated = mimeTypeFromContentType(contentTypeHeader);
			String inferred = inferMimeType(headers, bodyOffset, response, stated);
			List<P> cookies = new ArrayList<>();
			for (int i = 1; i < headers.size(); i++) {
				String h = headers.get(i);
				int c = h.indexOf(':');
				if (c != -1 && h.substring(0, c).trim().equalsIgnoreCase("Set-Cookie")) {
					String pair = h.substring(c + 1).trim();
					int eq = pair.indexOf('=');
					int semi = pair.indexOf(';');
					int valEnd = semi == -1 ? pair.length() : semi;
					if (eq != -1) {
						cookies.add(new P(pair.substring(0, eq), pair.substring(eq + 1, valEnd), PARAM_COOKIE, 0, 0, 0,
								0));
					}
				}
			}
			return new RespInfo(statusCode, bodyOffset, stated, inferred, cookies);
		}

		static String mimeTypeFromContentType(String contentType) {
			if (contentType == null || contentType.isEmpty()) {
				return "";
			}
			String ct = contentType.toLowerCase();
			if (ct.contains("html")) {
				return "HTML";
			}
			if (ct.contains("json")) {
				return "JSON";
			}
			if (ct.contains("xml")) {
				return "XML";
			}
			if (ct.contains("javascript") || ct.contains("ecmascript")) {
				return "SCRIPT";
			}
			if (ct.contains("css")) {
				return "CSS";
			}
			if (ct.contains("text/plain")) {
				return "TEXT";
			}
			if (ct.contains("image/")) {
				return "IMAGE";
			}
			String primary = ct.split(";")[0].trim();
			int slash = primary.indexOf('/');
			if (slash != -1) {
				return primary.substring(slash + 1).toUpperCase();
			}
			return primary.toUpperCase();
		}

		static String inferMimeType(List<String> headers, int bodyOffset, byte[] response, String stated) {
			int bodyLen = response.length - bodyOffset;
			String bodySample = "";
			if (bodyLen > 0 && bodyLen < 400000) {
				int n = Math.min(bodyLen, 4096);
				bodySample = new String(response, bodyOffset, n, StandardCharsets.ISO_8859_1);
			}
			String trimmed = bodySample.trim();
			if (trimmed.isEmpty()) {
				return stated;
			}
			if (trimmed.startsWith("<") && !trimmed.startsWith("<?xml")) {
				return "HTML";
			}
			if (trimmed.startsWith("<?xml")) {
				return "XML";
			}
			if (trimmed.startsWith("{") || trimmed.startsWith("[")) {
				return "JSON";
			}
			if (trimmed.startsWith("function") || trimmed.startsWith("var ") || trimmed.startsWith("/*")
					|| trimmed.startsWith("//")) {
				return "SCRIPT";
			}
			if (trimmed.startsWith("@") || trimmed.contains("{") && trimmed.contains("}") && trimmed.contains(":")
					&& !trimmed.contains("<")) {
				return "CSS";
			}
			return "TEXT";
		}

		static byte[] splice(byte[] message, int from, int to, byte[] replacement) {
			byte[] rep = replacement == null ? new byte[0] : replacement;
			byte[] out = new byte[message.length - (to - from) + rep.length];
			System.arraycopy(message, 0, out, 0, from);
			System.arraycopy(rep, 0, out, from, rep.length);
			System.arraycopy(message, to, out, from + rep.length, message.length - to);
			return out;
		}

		static byte[] updateParameter(byte[] request, P parameter, String newValue) {
			String value = newValue;
			if (parameter.getType() == PARAM_URL || parameter.getType() == PARAM_BODY) {
				value = urlEncode(newValue);
			}
			return splice(request, parameter.valueStart, parameter.valueEnd,
					value.getBytes(StandardCharsets.ISO_8859_1));
		}

		static P findParameter(byte[] request, String name, int type) {
			ReqInfo info = analyzeRequest(request);
			for (P p : info.getParameters()) {
				if (p.getName().equals(name) && p.getType() == type) {
					return p;
				}
			}
			return null;
		}

		static byte[] updateParameterByName(byte[] request, String name, int type, String newValue) {
			P found = findParameter(request, name, type);
			if (found == null) {
				return request;
			}
			return updateParameter(request, found, newValue);
		}

		static byte[] removeParameterByName(byte[] request, String name, int type) {
			P found = findParameter(request, name, type);
			if (found == null) {
				return request;
			}
			return removeParameter(request, found);
		}

		static byte[] removeParameter(byte[] request, P parameter) {
			int from = parameter.nameStart;
			int to = parameter.valueEnd;
			if (from > 0 && request[from - 1] == '&') {
				from = from - 1;
			} else if (from > 0 && request[from - 1] == ';') {
				from = from - 1;
			} else if (parameter.getType() == PARAM_MULTIPART) {
				if (from > 1) {
					if (from > 4 && request[from - 4] == '\r' && request[from - 3] == '\n' && request[from - 2] == '-'
							&& request[from - 1] == '-') {
						from = from - 4;
					}
				}
			} else if (to < request.length && request[to] == '&' && parameter.getType() != PARAM_COOKIE) {
				to = to + 1;
			} else if (to < request.length && request[to] == ';' && parameter.getType() == PARAM_COOKIE) {
				to = to + 1;
			}
			return splice(request, from, to, null);
		}

		static byte[] addUrlParameter(byte[] request, int queryStart, String name, String value) {
			boolean hasQuery = queryStart < request.length;
			int insertAt = request.length;
			byte[] addition = ((hasQuery ? "&" : "?") + urlEncode(name) + "=" + urlEncode(value))
					.getBytes(StandardCharsets.ISO_8859_1);
			return splice(request, insertAt, insertAt, addition);
		}

		static byte[] addBodyParameter(byte[] request, int bodyOffset, String contentType, String name, String value) {
			if (contentType != null && contentType.toLowerCase().contains("multipart/form-data")) {
				Matcher bm = Pattern.compile("boundary=(?:\"([^\"]+)\"|([^;\\s]+))").matcher(contentType);
				if (bm.find()) {
					String boundary = bm.group(1) != null ? bm.group(1) : bm.group(2);
					int last = lastIndexOf(request, ("--" + boundary + "--").getBytes(StandardCharsets.ISO_8859_1));
					if (last == -1) {
						last = request.length;
					}
					String part = "--" + boundary + "\r\nContent-Disposition: form-data; name=\""
							+ name.replace("\"", "") + "\"\r\n\r\n" + value + "\r\n";
					return splice(request, last, last, part.getBytes(StandardCharsets.ISO_8859_1));
				}
			}
			int insertAt = request.length;
			byte[] addition = ((request.length > bodyOffset ? "&" : "") + urlEncode(name) + "=" + urlEncode(value))
					.getBytes(StandardCharsets.ISO_8859_1);
			return splice(request, insertAt, insertAt, addition);
		}

		static int lastIndexOf(byte[] haystack, byte[] needle) {
			outer: for (int i = haystack.length - needle.length; i >= 0; i--) {
				for (int j = 0; j < needle.length; j++) {
					if (haystack[i + j] != needle[j]) {
						continue outer;
					}
				}
				return i;
			}
			return -1;
		}

		static String getTokenValueFromInputField(String document, String name) {
			Matcher m = Pattern.compile("<([a-zA-Z][a-zA-Z0-9]*)((?:\\s+[a-zA-Z0-9_-]+\\s*=\\s*(?:\"[^\"]*\"|'[^']*'|[^\\s>]*))*)\\s*/?>")
					.matcher(document);
			while (m.find()) {
				String attrs = m.group(2);
				Matcher nm = Pattern.compile("name\\s*=\\s*(?:\"([^\"]*)\"|'([^']*)'|([^\\s>]+))").matcher(attrs);
				if (!nm.find()) {
					continue;
				}
				String attrName = nm.group(1) != null ? nm.group(1) : (nm.group(2) != null ? nm.group(2) : nm.group(3));
				if (!attrName.equals(name)) {
					continue;
				}
				Matcher vm = Pattern.compile("value\\s*=\\s*(?:\"([^\"]*)\"|'([^']*)'|([^\\s>]+))").matcher(attrs);
				if (vm.find()) {
					String v = vm.group(1) != null ? vm.group(1) : (vm.group(2) != null ? vm.group(2) : vm.group(3));
					if (!v.isEmpty()) {
						return v;
					}
				}
				Matcher cm = Pattern.compile("content\\s*=\\s*(?:\"([^\"]*)\"|'([^']*)'|([^\\s>]+))").matcher(attrs);
				if (cm.find()) {
					String v = cm.group(1) != null ? cm.group(1) : (cm.group(2) != null ? cm.group(2) : cm.group(3));
					if (!v.isEmpty()) {
						return v;
					}
				}
			}
			return null;
		}
	}

	static final class Json {
		static final int OBJ = 0, ARR = 1, STR = 2, NUM = 3, TRUE = 4, FALSE = 5, NUL = 6;
		int kind;
		final Map<String, Json> members = new LinkedHashMap<>();
		final List<Json> items = new ArrayList<>();
		String text;
		String rawNumber;

		static String esc(String s) {
			StringBuilder sb = new StringBuilder();
			writeString(sb, s == null ? "" : s);
			return sb.substring(1, sb.length() - 1);
		}

		boolean isObj() {
			return kind == OBJ;
		}

		boolean isArr() {
			return kind == ARR;
		}

		boolean isPrim() {
			return kind >= STR && kind <= NUL;
		}

		String rawSpan() {
			switch (kind) {
			case STR:
				return text;
			case NUM:
				return rawNumber;
			case TRUE:
				return "true";
			case FALSE:
				return "false";
			default:
				return "null";
			}
		}

		String asString() {
			return rawSpan();
		}

		static Json parse(String s) {
			JsonParser p = new JsonParser(s);
			p.skipWs();
			Json v = p.parseValue();
			p.skipWs();
			if (p.pos < p.s.length()) {
				throw new RuntimeException("Trailing data in JSON at " + p.pos);
			}
			return v;
		}

		static Json parseLenient(String s) {
			return parse(s);
		}

		static Json obj() {
			Json j = new Json();
			j.kind = OBJ;
			return j;
		}

		static Json prim(String s) {
			Json j = new Json();
			j.kind = STR;
			j.text = s;
			return j;
		}

		void put(String key, Json value) {
			members.put(key, value);
		}

		@Override
		public String toString() {
			StringBuilder sb = new StringBuilder();
			write(sb);
			return sb.toString();
		}

		void write(StringBuilder sb) {
			switch (kind) {
			case OBJ:
				sb.append('{');
				boolean first = true;
				for (Map.Entry<String, Json> e : members.entrySet()) {
					if (!first) {
						sb.append(',');
					}
					first = false;
					writeString(sb, e.getKey());
					sb.append(':');
					if (e.getValue() == null) {
						sb.append("null");
					} else {
						e.getValue().write(sb);
					}
				}
				sb.append('}');
				break;
			case ARR:
				sb.append('[');
				boolean f2 = true;
				for (Json j : items) {
					if (!f2) {
						sb.append(',');
					}
					f2 = false;
					if (j == null) {
						sb.append("null");
					} else {
						j.write(sb);
					}
				}
				sb.append(']');
				break;
			case STR:
				writeString(sb, text);
				break;
			case NUM:
				sb.append(rawNumber);
				break;
			case TRUE:
				sb.append("true");
				break;
			case FALSE:
				sb.append("false");
				break;
			default:
				sb.append("null");
			}
		}

		static void writeString(StringBuilder sb, String s) {
			sb.append('"');
			for (int i = 0; i < s.length(); i++) {
				char c = s.charAt(i);
				switch (c) {
				case '"':
					sb.append("\\\"");
					break;
				case '\\':
					sb.append("\\\\");
					break;
				case '\n':
					sb.append("\\n");
					break;
				case '\r':
					sb.append("\\r");
					break;
				case '\t':
					sb.append("\\t");
					break;
				case '\b':
					sb.append("\\b");
					break;
				case '\f':
					sb.append("\\f");
					break;
				default:
					if (c < 0x20) {
						sb.append(String.format("\\u%04x", (int) c));
					} else {
						sb.append(c);
					}
				}
			}
			sb.append('"');
		}

		static final class JsonParser {
			final String s;
			int pos = 0;

			JsonParser(String s) {
				this.s = s == null ? "" : s;
			}

			void skipWs() {
				while (pos < s.length() && Character.isWhitespace(s.charAt(pos))) {
					pos++;
				}
			}

			Json parseValue() {
				skipWs();
				if (pos >= s.length()) {
					throw new RuntimeException("Unexpected end of JSON");
				}
				char c = s.charAt(pos);
				if (c == '{') {
					pos++;
					Json obj = new Json();
					obj.kind = OBJ;
					skipWs();
					if (pos < s.length() && s.charAt(pos) == '}') {
						pos++;
						return obj;
					}
					while (true) {
						skipWs();
						String key = parseKey();
						skipWs();
						if (pos >= s.length() || s.charAt(pos) != ':') {
							throw new RuntimeException("Expected ':' in JSON object at " + pos);
						}
						pos++;
						obj.members.put(key, parseValue());
						skipWs();
						if (pos < s.length() && s.charAt(pos) == ',') {
							pos++;
							continue;
						}
						if (pos < s.length() && s.charAt(pos) == '}') {
							pos++;
							return obj;
						}
						throw new RuntimeException("Expected ',' or '}' in JSON object at " + pos);
					}
				}
				if (c == '[') {
					pos++;
					Json arr = new Json();
					arr.kind = ARR;
					skipWs();
					if (pos < s.length() && s.charAt(pos) == ']') {
						pos++;
						return arr;
					}
					while (true) {
						arr.items.add(parseValue());
						skipWs();
						if (pos < s.length() && s.charAt(pos) == ',') {
							pos++;
							continue;
						}
						if (pos < s.length() && s.charAt(pos) == ']') {
							pos++;
							return arr;
						}
						throw new RuntimeException("Expected ',' or ']' in JSON array at " + pos);
					}
				}
				if (c == '"') {
					Json str = new Json();
					str.kind = STR;
					str.text = parseStringLit();
					return str;
				}
				if (c == 't' && s.startsWith("true", pos)) {
					pos += 4;
					Json j = new Json();
					j.kind = TRUE;
					return j;
				}
				if (c == 'f' && s.startsWith("false", pos)) {
					pos += 5;
					Json j = new Json();
					j.kind = FALSE;
					return j;
				}
				if (c == 'n' && s.startsWith("null", pos)) {
					pos += 4;
					Json j = new Json();
					j.kind = NUL;
					return j;
				}
				if (c == '-' || (c >= '0' && c <= '9')) {
					int start = pos;
					if (s.charAt(pos) == '-') {
						pos++;
					}
					while (pos < s.length() && (Character.isDigit(s.charAt(pos)) || s.charAt(pos) == '.'
							|| s.charAt(pos) == 'e' || s.charAt(pos) == 'E' || s.charAt(pos) == '+'
							|| s.charAt(pos) == '-')) {
						pos++;
					}
					Json num = new Json();
					num.kind = NUM;
					num.rawNumber = s.substring(start, pos);
					return num;
				}
				throw new RuntimeException("Unexpected character in JSON at " + pos + ": " + c);
			}

			String parseKey() {
				if (pos < s.length() && s.charAt(pos) == '"') {
					return parseStringLit();
				}
				throw new RuntimeException("Expected string key in JSON object at " + pos);
			}

			String parseStringLit() {
				pos++;
				StringBuilder sb = new StringBuilder();
				while (pos < s.length()) {
					char c = s.charAt(pos);
					if (c == '"') {
						pos++;
						return sb.toString();
					}
					if (c == '\\') {
						pos++;
						if (pos >= s.length()) {
							break;
						}
						char e = s.charAt(pos);
						switch (e) {
						case 'n':
							sb.append('\n');
							break;
						case 'r':
							sb.append('\r');
							break;
						case 't':
							sb.append('\t');
							break;
						case 'b':
							sb.append('\b');
							break;
						case 'f':
							sb.append('\f');
							break;
						case '/':
							sb.append('/');
							break;
						case '"':
							sb.append('"');
							break;
						case '\\':
							sb.append('\\');
							break;
						case 'u':
							if (pos + 4 < s.length()) {
								sb.append((char) Integer.parseInt(s.substring(pos + 1, pos + 5), 16));
								pos += 4;
							}
							break;
						default:
							sb.append(e);
						}
						pos++;
					} else {
						sb.append(c);
						pos++;
					}
				}
				throw new RuntimeException("Unterminated string in JSON at " + pos);
			}
		}

		static String jsonTokenValue(Json json, String name) {
			if (json.isObj()) {
				for (Map.Entry<String, Json> entry : json.members.entrySet()) {
					Json value = entry.getValue();
					if (value.isArr() || value.isObj()) {
						return jsonTokenValue(value, name);
					}
					if (value.isPrim()) {
						if (entry.getKey().equals(name)) {
							return value.asString();
						}
					}
				}
			}
			if (json.isArr()) {
				for (Json item : json.items) {
					if (item.isObj()) {
						return jsonTokenValue(item, name);
					}
				}
			}
			return null;
		}

		static void putJsonValue(Json jsonObject, String key, Token token) {
			String value = token.getValue();
			if (value == null) {
				return;
			}
			if (value.toLowerCase().equals("true") || value.toLowerCase().equals("false")) {
				Json j = new Json();
				j.kind = Boolean.parseBoolean(value.toLowerCase()) ? TRUE : FALSE;
				jsonObject.put(key, j);
			} else if (value.toLowerCase().equals("null")) {
				Json j = new Json();
				j.kind = NUL;
				jsonObject.put(key, j);
			} else if (isInt(value)) {
				Json j = new Json();
				j.kind = NUM;
				j.rawNumber = value;
				jsonObject.put(key, j);
			} else {
				jsonObject.put(key, prim(value));
			}
		}

		static boolean isInt(String value) {
			try {
				Integer.parseInt(value);
				return true;
			} catch (Exception e) {
				return false;
			}
		}

		static boolean modifyJsonTokenValue(Json json, Token token) {
			if (json.isObj()) {
				Iterator<Map.Entry<String, Json>> it = json.members.entrySet().iterator();
				while (it.hasNext()) {
					Map.Entry<String, Json> entry = it.next();
					Json value = entry.getValue();
					if (value.isArr() || value.isObj()) {
						modifyJsonTokenValue(value, token);
					}
					if (value.isPrim()) {
						if (entry.getKey().equals(token.getName()) || (!token.isCaseSensitiveTokenName()
								&& entry.getKey().toLowerCase().equals(token.getName().toLowerCase()))) {
							if (token.isRemove()) {
								it.remove();
							} else {
								putJsonValue(json, entry.getKey(), token);
							}
							return true;
						}
					}
				}
			}
			if (json.isArr()) {
				for (Json item : json.items) {
					if (item.isObj()) {
						modifyJsonTokenValue(item, token);
					}
				}
			}
			return false;
		}

		static void addJsonToken(Json json, Token token) {
			if (json.isObj()) {
				putJsonValue(json, token.getName(), token);
			}
		}

		static Json getBodyAsJson(byte[] message, int bodyOffset) {
			try {
				String bodyAsString = new String(message, bodyOffset, message.length - bodyOffset,
						StandardCharsets.UTF_8);
				return parseLenient(bodyAsString);
			} catch (Exception e) {
			}
			return null;
		}
	}

	static final class Dmp {

		enum Operation {
			EQUAL, INSERT, DELETE
		}

		static final class Diff {
			final Operation operation;
			final String text;

			Diff(Operation operation, String text) {
				this.operation = operation;
				this.text = text;
			}
		}

		static LinkedList<Diff> diffMain(String text1, String text2) {
			LinkedList<Diff> diffs = new LinkedList<>();
			String[] lines1 = splitLines(text1);
			String[] lines2 = splitLines(text2);
			int start = 0;
			while (start < lines1.length && start < lines2.length && lines1[start].equals(lines2[start])) {
				start++;
			}
			int end1 = lines1.length, end2 = lines2.length;
			while (end1 > start && end2 > start && lines1[end1 - 1].equals(lines2[end2 - 1])) {
				end1--;
				end2--;
			}
			if (start > 0) {
				StringBuilder sb = new StringBuilder();
				for (int i = 0; i < start; i++) {
					sb.append(lines1[i]);
				}
				diffs.add(new Diff(Operation.EQUAL, sb.toString()));
			}
			List<Diff> middle = diffRange(lines1, start, end1, lines2, start, end2);
			diffs.addAll(middle);
			if (end1 < lines1.length) {
				StringBuilder sb = new StringBuilder();
				for (int i = end1; i < lines1.length; i++) {
					sb.append(lines1[i]);
				}
				diffs.add(new Diff(Operation.EQUAL, sb.toString()));
			}
			merge(diffs);
			return diffs;
		}

		static List<Diff> diffRange(String[] a, int aStart, int aEnd, String[] b, int bStart, int bEnd) {
			int n = aEnd - aStart;
			int m = bEnd - bStart;
			List<Diff> out = new ArrayList<>();
			if (n == 0 && m == 0) {
				return out;
			}
			if (n == 0) {
				StringBuilder sb = new StringBuilder();
				for (int j = bStart; j < bEnd; j++) {
					sb.append(b[j]);
				}
				out.add(new Diff(Operation.INSERT, sb.toString()));
				return out;
			}
			if (m == 0) {
				StringBuilder sb = new StringBuilder();
				for (int i = aStart; i < aEnd; i++) {
					sb.append(a[i]);
				}
				out.add(new Diff(Operation.DELETE, sb.toString()));
				return out;
			}
			if ((long) n * m > 4_000_000L) {
				StringBuilder as = new StringBuilder();
				for (int i = aStart; i < aEnd; i++) {
					as.append(a[i]);
				}
				StringBuilder bs = new StringBuilder();
				for (int j = bStart; j < bEnd; j++) {
					bs.append(b[j]);
				}
				out.add(new Diff(Operation.DELETE, as.toString()));
				out.add(new Diff(Operation.INSERT, bs.toString()));
				return out;
			}
			int[][] table = new int[n + 1][m + 1];
			for (int i = n - 1; i >= 0; i--) {
				for (int j = m - 1; j >= 0; j--) {
					if (a[aStart + i].equals(b[bStart + j])) {
						table[i][j] = table[i + 1][j + 1] + 1;
					} else {
						table[i][j] = Math.max(table[i + 1][j], table[i][j + 1]);
					}
				}
			}
			int i = 0, j = 0;
			StringBuilder del = null, ins = null, eq = null;
			while (i < n && j < m) {
				if (a[aStart + i].equals(b[bStart + j])) {
					flush(out, del, ins);
					del = null;
					ins = null;
					if (eq == null) {
						eq = new StringBuilder();
					}
					eq.append(a[aStart + i]);
					i++;
					j++;
				} else if (table[i + 1][j] >= table[i][j + 1]) {
					flushEq(out, eq);
					eq = null;
					if (del == null) {
						del = new StringBuilder();
					}
					del.append(a[aStart + i]);
					i++;
				} else {
					flushEq(out, eq);
					eq = null;
					if (ins == null) {
						ins = new StringBuilder();
					}
					ins.append(b[bStart + j]);
					j++;
				}
			}
			flushEq(out, eq);
			while (i < n) {
				if (del == null) {
					del = new StringBuilder();
				}
				del.append(a[aStart + i]);
				i++;
			}
			while (j < m) {
				if (ins == null) {
					ins = new StringBuilder();
				}
				ins.append(b[bStart + j]);
				j++;
			}
			flush(out, del, ins);
			return out;
		}

		static void flushEq(List<Diff> out, StringBuilder eq) {
			if (eq != null && eq.length() > 0) {
				out.add(new Diff(Operation.EQUAL, eq.toString()));
			}
		}

		static void flush(List<Diff> out, StringBuilder del, StringBuilder ins) {
			if (del != null && del.length() > 0) {
				out.add(new Diff(Operation.DELETE, del.toString()));
			}
			if (ins != null && ins.length() > 0) {
				out.add(new Diff(Operation.INSERT, ins.toString()));
			}
		}

		static void merge(LinkedList<Diff> diffs) {
			boolean changed = true;
			while (changed) {
				changed = false;
				for (int i = 0; i < diffs.size() - 1; i++) {
					Diff d1 = diffs.get(i);
					Diff d2 = diffs.get(i + 1);
					if (d1.operation == d2.operation) {
						diffs.set(i, new Diff(d1.operation, d1.text + d2.text));
						diffs.remove(i + 1);
						changed = true;
					}
				}
			}
		}

		static String[] splitLines(String text) {
			List<String> lines = new ArrayList<>();
			int pos = 0;
			while (pos < text.length()) {
				int nl = text.indexOf('\n', pos);
				if (nl == -1) {
					lines.add(text.substring(pos));
					break;
				}
				lines.add(text.substring(pos, nl + 1));
				pos = nl + 1;
			}
			return lines.toArray(new String[0]);
		}
	}

	static final class ExtractionHelper {

		static boolean extractCurrentTokenValue(byte[] sessionResponse, RespInfo sessionResponseInfo, Token token) {
			if (token.doAutoExtractAtLocation(AutoExtractLocation.COOKIE)) {
				for (P cookie : sessionResponseInfo.getCookies()) {
					if (cookie.getName().equals(token.getExtractName())) {
						token.setValue(cookie.getValue());
						return true;
					}
				}
			}
			if (token.doAutoExtractAtLocation(AutoExtractLocation.HTML)
					&& (sessionResponseInfo.getStatedMimeType().equals("HTML")
							|| sessionResponseInfo.getInferredMimeType().equals("HTML"))) {
				try {
					String bodyAsString = new String(sessionResponse, sessionResponseInfo.getBodyOffset(),
							sessionResponse.length - sessionResponseInfo.getBodyOffset(), StandardCharsets.UTF_8);
					String value = Http.getTokenValueFromInputField(bodyAsString, token.getExtractName());
					if (value != null) {
						token.setValue(value);
						return true;
					}
				} catch (Exception e) {
				}
			}
			if (token.doAutoExtractAtLocation(AutoExtractLocation.JSON)
					&& (sessionResponseInfo.getStatedMimeType().equals("JSON")
							|| sessionResponseInfo.getInferredMimeType().equals("JSON"))) {
				Json jsonElement = Json.getBodyAsJson(sessionResponse, sessionResponseInfo.getBodyOffset());
				if (jsonElement != null) {
					String value = Json.jsonTokenValue(jsonElement, token.getExtractName());
					if (value != null) {
						token.setValue(value);
						return true;
					}
				}
			}
			return false;
		}

		static boolean extractTokenWithFromToString(byte[] sessionResponse, RespInfo responseInfo, Token token) {
			try {
				boolean doExtract = token.doFromToExtractAtLocation(FromToExtractLocation.ALL);
				for (FromToExtractLocation locationType : FromToExtractLocation.values()) {
					if (locationType != FromToExtractLocation.ALL && locationType != FromToExtractLocation.HEADER
							&& locationType != FromToExtractLocation.BODY) {
						if (token.doFromToExtractAtLocation(locationType)
								&& (responseInfo.getStatedMimeType().toUpperCase().equals(locationType.toString())
										|| responseInfo.getInferredMimeType().toUpperCase()
												.equals(locationType.toString()))) {
							doExtract = true;
							break;
						}
					}
				}
				if (responseInfo.getInferredMimeType().equals("") && responseInfo.getStatedMimeType().equals("")) {
					doExtract = true;
				}
				if (doExtract) {
					String responseAsString = null;
					if (token.doFromToExtractAtLocation(FromToExtractLocation.HEADER)
							&& token.doFromToExtractAtLocation(FromToExtractLocation.BODY)) {
						responseAsString = new String(sessionResponse, StandardCharsets.UTF_8);
					} else if (token.doFromToExtractAtLocation(FromToExtractLocation.HEADER)
							&& !token.doFromToExtractAtLocation(FromToExtractLocation.BODY)) {
						responseAsString = new String(sessionResponse, 0, responseInfo.getBodyOffset(),
								StandardCharsets.UTF_8);
					} else if (!token.doFromToExtractAtLocation(FromToExtractLocation.HEADER)
							&& token.doFromToExtractAtLocation(FromToExtractLocation.BODY)) {
						responseAsString = new String(sessionResponse, responseInfo.getBodyOffset(),
								sessionResponse.length - responseInfo.getBodyOffset(), StandardCharsets.UTF_8);
					}
					if (responseAsString != null) {
						int beginIndex = responseAsString.indexOf(token.getGrepFromString());
						if (beginIndex != -1) {
							beginIndex = beginIndex + token.getGrepFromString().length();
							String lineWithValue = responseAsString.substring(beginIndex).split("\n")[0];
							String value = null;
							if (token.getGrepToString().equals("")) {
								value = lineWithValue;
							} else {
								if (lineWithValue.contains(token.getGrepToString())) {
									value = lineWithValue.substring(0, lineWithValue.indexOf(token.getGrepToString()));
								}
							}
							if (value != null) {
								token.setValue(value);
								return true;
							}
						}
					}
				}
			} catch (Exception e) {
			}
			return false;
		}

		static ArrayList<Token> extractTokensFromMessages(List<Msg> messages) {
			HashMap<String, Token> tokenMap = new HashMap<>();
			String[] staticPatterns = Setting.getValueAsArray(Setting.Item.AUTOSET_PARAM_STATIC_PATTERNS);
			String[] dynamicPatterns = Setting.getValueAsArray(Setting.Item.AUTOSET_PARAM_DYNAMIC_PATTERNS);
			for (Msg message : messages) {
				if (message.request != null) {
					ReqInfo requestInfo = Http.analyzeRequest(message.request);
					for (P param : requestInfo.getParameters()) {
						boolean process = false;
						boolean isDynamic = false;
						for (String pattern : staticPatterns) {
							if (param.getName().toLowerCase().contains(pattern)) {
								process = true;
								break;
							}
						}
						for (String pattern : dynamicPatterns) {
							if (param.getName().toLowerCase().contains(pattern)) {
								process = true;
								isDynamic = true;
								break;
							}
						}
						if (process) {
							boolean autoExtract = isDynamic;
							if (tokenMap.containsKey(param.getName())) {
								autoExtract = tokenMap.get(param.getName()).isAutoExtract();
							}
							Token token = null;
							String urlDecodedName;
							urlDecodedName = urlDecode(param.getName());
							String urlDecodedValue;
							urlDecodedValue = urlDecode(param.getValue());
							if (param.getType() == PARAM_COOKIE) {
								token = new TokenBuilder().setName(urlDecodedName)
										.setTokenLocationSet(EnumSet.of(TokenLocation.COOKIE))
										.setAutoExtractLocationSet(EnumSet.of(AutoExtractLocation.COOKIE))
										.setValue(param.getValue()).setExtractName(param.getName())
										.setIsAutoExtract(true).build();
							}
							if (param.getType() == PARAM_URL) {
								token = new TokenBuilder().setName(urlDecodedName)
										.setTokenLocationSet(EnumSet.of(TokenLocation.URL))
										.setAutoExtractLocationSet(EnumSet.of(AutoExtractLocation.HTML))
										.setValue(urlDecodedValue).setExtractName(urlDecodedName)
										.setIsAutoExtract(autoExtract).setIsStaticValue(!autoExtract).build();
							}
							if (param.getType() == PARAM_BODY) {
								token = new TokenBuilder().setName(urlDecodedName)
										.setTokenLocationSet(EnumSet.of(TokenLocation.BODY))
										.setAutoExtractLocationSet(EnumSet.of(AutoExtractLocation.HTML))
										.setValue(urlDecodedValue).setExtractName(urlDecodedName)
										.setIsAutoExtract(autoExtract).setIsStaticValue(!autoExtract).build();
							}
							if (param.getType() == PARAM_JSON) {
								token = new TokenBuilder().setName(urlDecodedName)
										.setTokenLocationSet(EnumSet.of(TokenLocation.JSON))
										.setAutoExtractLocationSet(EnumSet.of(AutoExtractLocation.JSON))
										.setValue(urlDecodedValue).setExtractName(urlDecodedName)
										.setIsAutoExtract(autoExtract).setIsStaticValue(!autoExtract).build();
							}
							if (token != null) {
								tokenMap.put(token.getName(), token);
							}
						}
					}
				}
				if (message.response != null) {
					RespInfo responseInfo = Http.analyzeResponse(message.response);
					for (P cookie : responseInfo.getCookies()) {
						Token token = new TokenBuilder().setName(cookie.getName())
								.setTokenLocationSet(EnumSet.of(TokenLocation.COOKIE))
								.setAutoExtractLocationSet(EnumSet.of(AutoExtractLocation.COOKIE))
								.setExtractName(cookie.getName()).setIsAutoExtract(true).build();
						tokenMap.put(token.getName(), token);
					}
					if (responseInfo.getStatedMimeType().equals("JSON")
							|| responseInfo.getInferredMimeType().equals("JSON")) {
						Json jsonElement = Json.getBodyAsJson(message.response, responseInfo.getBodyOffset());
						if (jsonElement != null) {
							createTokensFromJson(jsonElement, tokenMap, staticPatterns);
						}
					}
				}
			}
			ArrayList<Token> tokenList = new ArrayList<>(tokenMap.values());
			tokenList.sort((t1, t2) -> t1.sortString().compareTo(t2.sortString()));
			return tokenList;
		}

		static void createTokensFromJson(Json jsonElement, HashMap<String, Token> tokenMap, String[] staticPatterns) {
			if (jsonElement.isObj()) {
				for (Map.Entry<String, Json> entry : jsonElement.members.entrySet()) {
					Json value = entry.getValue();
					if (value.isArr() || value.isObj()) {
						createTokensFromJson(value, tokenMap, staticPatterns);
					}
					if (value.isPrim()) {
						for (String pattern : staticPatterns) {
							if (entry.getKey().toLowerCase().contains(pattern)) {
								Token token = new TokenBuilder().setName(entry.getKey())
										.setTokenLocationSet(EnumSet.of(TokenLocation.JSON))
										.setAutoExtractLocationSet(EnumSet.of(AutoExtractLocation.JSON))
										.setExtractName(entry.getKey()).setIsAutoExtract(true).build();
								tokenMap.put(token.getName(), token);
								break;
							}
						}
					}
				}
			}
			if (jsonElement.isArr()) {
				for (Json arrayJsonEl : jsonElement.items) {
					if (arrayJsonEl.isObj()) {
						createTokensFromJson(arrayJsonEl, tokenMap, staticPatterns);
					}
				}
			}
		}
	}

	static final class RequestModifHelper {

		static List<String> getModifiedHeaders(List<String> currentHeaders, Session session) {
			List<String> headers = new ArrayList<>(currentHeaders);
			replaceParamInPath(headers, session);
			if (session.isTestCors()) {
				setOptionsMethod(headers);
			}
			if (session.isRemoveHeaders()) {
				String[] headersToRemoveSplit = session.getHeadersToRemove().replace("\r", "").split("\n");
				Iterator<String> iterator = headers.iterator();
				while (iterator.hasNext()) {
					String header = iterator.next();
					for (int i = 0; i < headersToRemoveSplit.length; i++) {
						if (header.split(":")[0].equals(headersToRemoveSplit[i].split(":")[0])) {
							iterator.remove();
						}
					}
				}
			}
			for (String headerToReplace : getHeaderToReplaceList(session)) {
				int keyIndex = headerToReplace.indexOf(":");
				if (keyIndex != -1) {
					String headerKey = headerToReplace.substring(0, keyIndex + 1);
					boolean headerReplaced = false;
					for (int i = 0; i < headers.size(); i++) {
						if (headers.get(i).startsWith(headerKey)) {
							headers.set(i, headerToReplace);
							headerReplaced = true;
							break;
						}
					}
					if (!headerReplaced) {
						headers.add(headerToReplace);
					}
				}
			}
			return headers;
		}

		private static void replaceParamInPath(List<String> headers, Session session) {
			int paramIndex = headers.get(0).indexOf("?");
			String pathHeader;
			String appendix = "";
			if (paramIndex != -1) {
				pathHeader = headers.get(0).substring(0, paramIndex);
				appendix = headers.get(0).substring(paramIndex);
			} else {
				pathHeader = headers.get(0);
			}
			for (Token token : session.getTokens()) {
				if (token.getValue() != null && !token.isRemove() && token.doReplaceAtLocation(TokenLocation.PATH)) {
					String tokenInPathName = "/" + token.getName() + "/";
					int startIndex;
					if (token.isCaseSensitiveTokenName()) {
						startIndex = pathHeader.indexOf(tokenInPathName);
					} else {
						startIndex = pathHeader.toLowerCase().indexOf(tokenInPathName.toLowerCase());
					}
					if (startIndex != -1) {
						startIndex = startIndex + tokenInPathName.length();
						int endIndex = 99999;
						String[] delims = { "/", " ", ";" };
						for (String delim : delims) {
							int delimIndex = pathHeader.indexOf(delim, startIndex);
							if (delimIndex != -1 && (delimIndex < endIndex)) {
								endIndex = delimIndex;
							}
						}
						if (endIndex == 99999 && !appendix.equals("")) {
							endIndex = pathHeader.length();
						}
						if (endIndex != 99999) {
							pathHeader = pathHeader.substring(0, startIndex) + token.getValue()
									+ pathHeader.substring(endIndex);
							headers.set(0, pathHeader + appendix);
						}
					}
					String urlPathParameter = ";" + token.getName() + "=";
					int startIndex1;
					if (token.isCaseSensitiveTokenName()) {
						startIndex1 = pathHeader.indexOf(urlPathParameter);
					} else {
						startIndex1 = pathHeader.toLowerCase().indexOf(urlPathParameter.toLowerCase());
					}
					if (startIndex1 != -1) {
						startIndex1 = startIndex1 + urlPathParameter.length();
						int endIndex1 = pathHeader.indexOf(";", startIndex1);
						if (endIndex1 == -1) {
							endIndex1 = pathHeader.length();
						}
						if (endIndex1 != -1) {
							pathHeader = pathHeader.substring(0, startIndex1) + token.getValue()
									+ pathHeader.substring(endIndex1);
							headers.set(0, pathHeader + appendix);
						}
					}
				}
			}
		}

		private static void setOptionsMethod(List<String> headers) {
			int methodIndex = headers.get(0).indexOf(" ");
			if (methodIndex != -1) {
				String header = "OPTIONS" + headers.get(0).substring(methodIndex);
				headers.set(0, header);
			}
		}

		private static ArrayList<String> getHeaderToReplaceList(Session session) {
			HashMap<String, String> headerToReplaceMap = new HashMap<>();
			String[] headersToReplace = session.getHeadersToReplace().replace("\r", "").split("\n");
			for (String headerToReplace : headersToReplace) {
				String[] headerKeyValuePair = headerToReplace.split(":");
				if (headerKeyValuePair.length > 1) {
					headerToReplaceMap.put(headerKeyValuePair[0], headerToReplace);
				}
			}
			for (String headerToReplace : headersToReplace) {
				String[] headerKeyValuePair = headerToReplace.split(":");
				if (headerKeyValuePair.length > 1) {
					String headerKey = headerKeyValuePair[0];
					for (Token token : session.getTokens()) {
						if (headerToReplace.contains(token.getHeaderInsertionPointName())) {
							int startIndex = headerToReplace.indexOf(token.getHeaderInsertionPointName());
							int endIndex = headerToReplace.indexOf(INSERTION_POINT_IDENTIFIER,
									startIndex + INSERTION_POINT_IDENTIFIER.length())
									+ INSERTION_POINT_IDENTIFIER.length();
							if (startIndex != -1 && endIndex != -1) {
								if (token.getValue() != null) {
									headerToReplace = headerToReplace.substring(0, startIndex) + token.getValue()
											+ headerToReplace.substring(endIndex);
									headerToReplaceMap.put(headerKey, headerToReplace);
								}
							}
						}
					}
					if (!headerToReplaceMap.containsKey(headerKey)) {
						headerToReplaceMap.put(headerKey, headerToReplace);
					}
				}
			}
			ArrayList<String> headerToReplaceList = new ArrayList<>();
			for (String headerKey : headerToReplaceMap.keySet()) {
				headerToReplaceList.add(headerToReplaceMap.get(headerKey));
			}
			return headerToReplaceList;
		}

		static byte[] getModifiedRequest(byte[] originalRequest, Session session, TokenPriority tokenPriority) {
			ReqInfo originalRequestInfo = Http.analyzeRequest(originalRequest);
			byte[] modifiedRequest = applyMatchesAndReplaces(session, originalRequest);
			for (Token token : session.getTokens()) {
				if (token.getValue() != null || token.isRemove() || token.isPromptForInput()) {
					modifiedRequest = getModifiedRequest(modifiedRequest, originalRequestInfo, session, token,
							tokenPriority);
				}
			}
			return modifiedRequest;
		}

		private static byte[] applyMatchesAndReplaces(Session session, byte[] request) {
			if (session.getMatchAndReplaceList().size() > 0) {
				try {
					String requestAsString = new String(request, StandardCharsets.ISO_8859_1);
					for (MatchAndReplace matchAndReplace : session.getMatchAndReplaceList()) {
						int endIndex = requestAsString.indexOf(matchAndReplace.getMatch());
						while (endIndex != -1) {
							requestAsString = requestAsString.substring(0, endIndex) + matchAndReplace.getReplace()
									+ requestAsString.substring(endIndex + matchAndReplace.getMatch().length(),
											requestAsString.length());
							endIndex = requestAsString.indexOf(matchAndReplace.getMatch(), endIndex);
						}
					}
					return requestAsString.getBytes(StandardCharsets.ISO_8859_1);
				} catch (Exception e) {
				}
			}
			return request;
		}

		private static byte[] getModifiedRequest(byte[] request, ReqInfo originalRequestInfo, Session session,
				Token token, TokenPriority tokenPriority) {
			byte[] modifiedRequest = request;
			boolean tokenExists = false;
			for (P parameter : originalRequestInfo.getParameters()) {
				boolean isAlias = false;
				String[] aliases = token.getAliases().split(",");
				for (String alias : aliases) {
					if (parameter.getName().equals(alias.trim())) {
						isAlias = true;
						break;
					}
				}
				if (token.getName().equals("*") && token.isStaticValue()
						&& (parameter.getType() == PARAM_URL || parameter.getType() == PARAM_BODY)) {
					modifiedRequest = Http.updateParameterByName(modifiedRequest, parameter.getName(),
							parameter.getType(), token.getValue());
				}
				if (parameter.getName().equals(token.getName()) || parameter.getName().equals(token.getUrlEncodedName())
						|| (!token.isCaseSensitiveTokenName()
								&& parameter.getName().toLowerCase().equals(token.getName().toLowerCase()))
						|| isAlias) {
					tokenExists = true;
					String paramLocation = null;
					if (parameter.getType() == PARAM_URL) {
						if (token.doReplaceAtLocation(TokenLocation.URL)) {
							paramLocation = "URL";
						}
					}
					if (parameter.getType() == PARAM_COOKIE) {
						if (token.doReplaceAtLocation(TokenLocation.COOKIE)) {
							paramLocation = "Cookie";
						}
					}
					if (parameter.getType() == PARAM_BODY) {
						if (token.doReplaceAtLocation(TokenLocation.BODY)) {
							paramLocation = "Body";
						}
					}
					if (parameter.getType() == PARAM_JSON) {
						if (token.doReplaceAtLocation(TokenLocation.JSON)) {
							paramLocation = "Json";
						}
					}
					if (paramLocation != null) {
						if (token.isPromptForInput()) {
							JLabel message = new JLabel("<html><strong>" + EXTENSION_NAME
									+ "</strong><br>" + "Enter Parameter Value<br>Session: " + session.getName()
									+ "<br>Parameter Name: " + token.getName() + "<br>"
									+ "Parameter Location: " + paramLocation + "<br></html>");
							message.putClientProperty("html.disable", null);
							String paramValue = JOptionPane.showInputDialog(session.getStatusPanel(), message);
							token.setValue(paramValue);
							session.getStatusPanel().updateTokenStatus(token);
						}
						if (token.isRemove()) {
							if (parameter.getType() == PARAM_JSON) {
								modifiedRequest = getModifiedJsonRequest(request, originalRequestInfo, token);
							} else {
								modifiedRequest = Http.removeParameterByName(modifiedRequest, parameter.getName(),
										parameter.getType());
							}
						} else if (token.getValue() != null) {
							tokenPriority.setPriority(tokenPriority.getPriority() + 1);
							if (parameter.getType() == PARAM_JSON) {
								modifiedRequest = getModifiedJsonRequest(request, originalRequestInfo, token);
							} else {
								modifiedRequest = Http.updateParameterByName(modifiedRequest, parameter.getName(),
										parameter.getType(), token.getValue());
							}
						}
					}
				}
			}
			if (!tokenExists && token.isAddIfNotExists()) {
				byte requestType = (byte) originalRequestInfo.getContentType();
				int parameterType = PARAM_URL;
				if (requestType == CONTENT_TYPE_NONE || requestType == CONTENT_TYPE_UNKNOWN) {
					parameterType = PARAM_URL;
				} else if (requestType == CONTENT_TYPE_MULTIPART || requestType == CONTENT_TYPE_URL_ENCODED) {
					parameterType = PARAM_BODY;
				} else if (requestType == CONTENT_TYPE_JSON) {
					return getModifiedJsonRequest(modifiedRequest, originalRequestInfo, token);
				}
				if (parameterType == PARAM_URL) {
					modifiedRequest = Http.addUrlParameter(modifiedRequest, originalRequestInfo.getBodyOffset(),
							token.getUrlEncodedName(), token.getValue());
				} else {
					String contentType = Http.headerValue(originalRequestInfo.getHeaders(), "Content-Type");
					modifiedRequest = Http.addBodyParameter(modifiedRequest, originalRequestInfo.getBodyOffset(),
							contentType, token.getName(), token.getValue());
				}
			}
			return modifiedRequest;
		}

		private static byte[] getModifiedJsonRequest(byte[] request, ReqInfo originalRequestInfo, Token token) {
			if (!token.isRemove() && token.getValue() == null) {
				return request;
			}
			Json jsonElement = null;
			try {
				String bodyAsString = new String(request, originalRequestInfo.getBodyOffset(),
						request.length - originalRequestInfo.getBodyOffset(), StandardCharsets.UTF_8);
				jsonElement = Json.parseLenient(bodyAsString);
			} catch (Exception e) {
				return request;
			}
			boolean modified = Json.modifyJsonTokenValue(jsonElement, token);
			if (!modified && token.isAddIfNotExists()) {
				Json.addJsonToken(jsonElement, token);
			}
			String jsonBody = jsonElement.toString();
			List<String> headers = new ArrayList<>(originalRequestInfo.getHeaders());
			for (int i = 0; i < headers.size(); i++) {
				if (headers.get(i).startsWith("Content-Length:")) {
					headers.set(i, "Content-Length: " + jsonBody.length());
				}
			}
			byte[] modifiedRequest = Http.buildHttpMessage(headers, jsonBody.getBytes(StandardCharsets.UTF_8));
			return modifiedRequest;
		}
	}

	static final class RequestController {

		void analyze(Msg originalRequestResponse) {
			if (originalRequestResponse == null || originalRequestResponse.request == null) {
				return;
			}
			Config currentConfig = CONFIG;
			int mapId = currentConfig.getNextMapId();
			ReqInfo originalRequestInfo = Http.analyzeRequest(originalRequestResponse.request);
			RespInfo originalResponseInfo = null;
			if (originalRequestResponse.response != null) {
				originalResponseInfo = Http.analyzeResponse(originalRequestResponse.response);
			}
			for (Session session : currentConfig.getSessions()) {
				boolean isFiltered = false;
				if (!session.getStatusPanel().isRunning()) {
					AnalyzerRequestResponse analyzerRequestResponse = new AnalyzerRequestResponse(null, Bypass.NA,
							"Filtered due to paused session.", -1, -1);
					session.putRequestResponse(mapId, analyzerRequestResponse);
					session.getStatusPanel().incrementAmountOfFitleredRequests();
					isFiltered = true;
				} else if (session.isFilterRequestsWithSameHeader()
						&& isSameHeader(originalRequestInfo.getHeaders(), session)) {
					AnalyzerRequestResponse analyzerRequestResponse = new AnalyzerRequestResponse(null, Bypass.NA,
							"Filtered due to same header.", -1, -1);
					session.putRequestResponse(mapId, analyzerRequestResponse);
					session.getStatusPanel().incrementAmountOfFitleredRequests();
					isFiltered = true;
				} else if (session.isRestrictToScope() && !scopeMatches(originalRequestResponse.service,
						originalRequestInfo, session)) {
					AnalyzerRequestResponse analyzerRequestResponse = new AnalyzerRequestResponse(null, Bypass.NA,
							"Filtered due to scope restriction.", -1, -1);
					session.putRequestResponse(mapId, analyzerRequestResponse);
					session.getStatusPanel().incrementAmountOfFitleredRequests();
					isFiltered = true;
				}
				if (!isFiltered) {
					TokenPriority tokenPriority = new TokenPriority();
					byte[] modifiedRequest = RequestModifHelper.getModifiedRequest(originalRequestResponse.request,
							session, tokenPriority);
					ReqInfo modifiedRequestInfo = Http.analyzeRequest(modifiedRequest);
					byte[] modifiedMessageBody = Arrays.copyOfRange(modifiedRequest,
							modifiedRequestInfo.getBodyOffset(), modifiedRequest.length);
					List<String> modifiedHeaders = RequestModifHelper.getModifiedHeaders(
							modifiedRequestInfo.getHeaders(), session);
					byte[] message = Http.buildHttpMessage(modifiedHeaders, modifiedMessageBody);
					Msg sessionRequestResponse = sendRequest(originalRequestResponse.service, message);
					if (sessionRequestResponse.request != null && sessionRequestResponse.response != null) {
						RespInfo sessionResponseInfo = Http.analyzeResponse(sessionRequestResponse.response);
						for (Token token : session.getTokens()) {
							boolean success = false;
							if (token.isAutoExtract()) {
								success = ExtractionHelper.extractCurrentTokenValue(sessionRequestResponse.response,
										sessionResponseInfo, token);
							}
							if (token.isFromToString()) {
								success = ExtractionHelper.extractTokenWithFromToString(
										sessionRequestResponse.response, sessionResponseInfo, token);
							}
							if (success) {
								session.getStatusPanel().updateTokenStatus(token);
								if (token.getRequestResponse() == null
										|| token.getPriority() <= tokenPriority.getPriority()) {
									token.setRequestResponse(sessionRequestResponse);
									token.setPriority(tokenPriority.getPriority());
								}
							}
						}
						if (originalRequestResponse.response != null) {
							Bypass bypassConstant = analyzeResponse(originalRequestResponse.response,
									sessionRequestResponse.response, originalResponseInfo, sessionResponseInfo);
							AnalyzerRequestResponse analyzerRequestResponse = new AnalyzerRequestResponse(
									sessionRequestResponse, bypassConstant, null, sessionResponseInfo.getStatusCode(),
									sessionRequestResponse.response.length - sessionResponseInfo.getBodyOffset());
							session.putRequestResponse(mapId, analyzerRequestResponse);
						} else {
							AnalyzerRequestResponse analyzerRequestResponse = new AnalyzerRequestResponse(
									sessionRequestResponse, Bypass.NA, null, sessionResponseInfo.getStatusCode(),
									sessionRequestResponse.response.length - sessionResponseInfo.getBodyOffset());
							session.putRequestResponse(mapId, analyzerRequestResponse);
						}
					} else {
						AnalyzerRequestResponse analyzerRequestResponse = new AnalyzerRequestResponse(null, Bypass.NA,
								"Session Request / Response is null. Probably no response "
										+ "received from server.",
								-1, -1);
						session.putRequestResponse(mapId, analyzerRequestResponse);
					}
				}
			}
			String url = "";
			if (originalRequestInfo.getQuery() == null) {
				url = originalRequestInfo.getPath();
			} else {
				url = originalRequestInfo.getPath() + "?" + originalRequestInfo.getQuery();
			}
			String infoText = null;
			if (originalRequestResponse.response == null) {
				infoText = "Request Dropped. No Response to show.";
			}
			int originalStatusCode = -1;
			int originalResponseContentLength = -1;
			if (originalResponseInfo != null) {
				originalStatusCode = originalResponseInfo.getStatusCode();
				originalResponseContentLength = originalRequestResponse.response.length
						- originalResponseInfo.getBodyOffset();
			}
			OriginalRequestResponse requestResponse = new OriginalRequestResponse(mapId, originalRequestResponse,
					originalRequestInfo.getMethod(), url, infoText, originalStatusCode,
					originalResponseContentLength);
			currentConfig.getTableModel().addNewRequestResponse(requestResponse);
			GenericHelper.animateExtensionTab(INSTANCE.mainPanel);
		}

		Msg sendRequest(HttpService service, byte[] message) {
			try {
				HttpClient.Options options = new HttpClient.Options();
				options.handlers = false;
				HttpClient client = new HttpClient();
				HttpClient.Result result = client.send(service, new HttpMessage(message), options);
				if (result.ok() && result.response != null) {
					return new Msg(result.finalService != null ? result.finalService : service, message,
							result.response.raw());
				}
				return new Msg(service, message, null);
			} catch (Exception e) {
				return new Msg(service, message, null);
			}
		}

		boolean scopeMatches(HttpService service, ReqInfo requestInfo, Session session) {
			String scopeProtocol = session.getScopeProtocol();
			String scopeHost = session.getScopeHost();
			String scopePath = session.getScopePath();
			if (scopeHost != null) {
				String urlPath = requestInfo.getPath();
				String protocol = service.secure() ? "https" : "http";
				if (requestInfo.getHost() != null && requestInfo.getHost().equals(scopeHost)
						&& protocol.equals(scopeProtocol)
						&& (urlPath.equals(scopePath) || scopePath.equals("") || scopePath.equals("/"))) {
					return true;
				}
			}
			return false;
		}

		boolean isSameHeader(List<String> headers, Session session) {
			String[] headersToReplace = session.getHeadersToReplace().split("\n");
			for (String headerToReplace : headersToReplace) {
				if (!headers.contains(headerToReplace)) {
					return false;
				}
			}
			return true;
		}

		Bypass analyzeResponse(byte[] originalResponse, byte[] sessionResponse, RespInfo originalResponseInfo,
				RespInfo sessionResponseInfo) {
			Config currentConfig = CONFIG;
			byte[] originalResponseBody = Arrays.copyOfRange(originalResponse, originalResponseInfo.getBodyOffset(),
					originalResponse.length);
			byte[] sessionResponseBody = Arrays.copyOfRange(sessionResponse, sessionResponseInfo.getBodyOffset(),
					sessionResponse.length);
			if (Arrays.equals(originalResponseBody, sessionResponseBody)
					&& (originalResponseInfo.getStatusCode() == sessionResponseInfo.getStatusCode()
							|| !currentConfig.respectResponseCodeForSameStatus)) {
				return Bypass.SAME;
			}
			if (originalResponseInfo.getStatusCode() == sessionResponseInfo.getStatusCode()
					|| !currentConfig.respectResponseCodeForSimilarStatus) {
				int range = originalResponseBody.length / (100 / currentConfig.deviationForSimilarStatus);
				int difference = originalResponseBody.length - sessionResponseBody.length;
				if (difference <= range && difference >= -range) {
					return Bypass.SIMILAR;
				}
			}
			return Bypass.DIFFERENT;
		}
	}

	static class RequestFilter {

		HintCheckBox onOffButton = null;
		int amountOfFilteredRequests = 0;
		String[] stringLiterals = null;
		final int filterIndex;
		final String description;

		RequestFilter(int filterIndex, String description) {
			this.filterIndex = filterIndex;
			this.description = description;
		}

		void registerOnOffButton(HintCheckBox button) {
			onOffButton = button;
			button.putClientProperty("html.disable", null);
			button.setHint(getInfoText());
		}

		void incrementFiltered() {
			amountOfFilteredRequests++;
			if (onOffButton != null) {
				String textWithoutFilterAmount = onOffButton.getText().split(" \\(")[0];
				onOffButton.setText(textWithoutFilterAmount + " (Filtered: " + amountOfFilteredRequests + ")");
				GenericHelper.uiUpdateAnimation(onOffButton, new Color(240, 110, 0));
			}
		}

		void resetFilteredAmount() {
			amountOfFilteredRequests = 0;
			if (onOffButton != null) {
				String textWithoutFilterAmount = onOffButton.getText().split(" \\(")[0];
				onOffButton.setText(textWithoutFilterAmount);
			}
		}

		boolean filterRequest(String tool, HttpService service, ReqInfo requestInfo, RespInfo responseInfo) {
			if (this instanceof InScopeFilter) {
				return ((InScopeFilter) this).doFilter(service, requestInfo);
			}
			if (this instanceof OnlyProxyFilter) {
				return ((OnlyProxyFilter) this).doFilter(tool);
			}
			if (this instanceof FileTypeFilter) {
				return ((FileTypeFilter) this).doFilter(requestInfo, responseInfo);
			}
			if (this instanceof MethodFilter) {
				return ((MethodFilter) this).doFilter(requestInfo);
			}
			if (this instanceof StatusCodeFilter) {
				return ((StatusCodeFilter) this).doFilter(responseInfo);
			}
			if (this instanceof PathFilter) {
				return ((PathFilter) this).doFilter(requestInfo);
			}
			if (this instanceof QueryFilter) {
				return ((QueryFilter) this).doFilter(requestInfo);
			}
			return false;
		}

		boolean hasStringLiterals() {
			return false;
		}

		String[] getFilterStringLiterals() {
			return stringLiterals;
		}

		void setFilterStringLiterals(String[] stringLiterals) {
			this.stringLiterals = stringLiterals;
			if (onOffButton != null) {
				onOffButton.setHint(getInfoText());
			}
		}

		void setIsSelected(boolean selected) {
			onOffButton.setSelected(selected);
		}

		boolean isSelected() {
			return onOffButton != null && onOffButton.isSelected();
		}

		String toJson() {
			String json = "{\"filterIndex\":" + filterIndex + ",\"isSelected\":" + isSelected();
			if (!hasStringLiterals()) {
				json = json + "}";
			} else {
				json = json + ",\"stringLiterals\":[";
				for (int i = 0; i < getFilterStringLiterals().length; i++) {
					if (i == getFilterStringLiterals().length - 1) {
						json = json + "\"" + Json.esc(getFilterStringLiterals()[i]) + "\"";
					} else {
						json = json + "\"" + Json.esc(getFilterStringLiterals()[i]) + "\",";
					}
				}
				json = json + "]}";
			}
			return json;
		}

		String getInfoText() {
			if (onOffButton != null) {
				if (hasStringLiterals()) {
					return "<html>" + getDescription() + "<br><strong><em>"
							+ GenericHelper.getArrayAsString(getFilterStringLiterals()) + "</em></strong></html>";
				} else {
					return getDescription();
				}
			}
			return "";
		}

		int getFilterIndex() {
			return filterIndex;
		}

		String getDescription() {
			return description;
		}
	}

	static final class InScopeFilter extends RequestFilter {
		InScopeFilter(int filterIndex, String description) {
			super(filterIndex, description);
		}

		boolean doFilter(HttpService service, ReqInfo requestInfo) {
			if (isSelected()) {
				Scope scope = ctx != null ? ctx.scope() : null;
				if (scope == null || !scope.isInScope(service, requestInfo.getPath())) {
					incrementFiltered();
					return true;
				}
			}
			return false;
		}
	}

	static final class OnlyProxyFilter extends RequestFilter {
		OnlyProxyFilter(int filterIndex, String description) {
			super(filterIndex, description);
		}

		boolean doFilter(String tool) {
			if (isSelected()) {
				if ("proxy".equals(tool)) {
					return false;
				} else if ("repeater".equals(tool)) {
					incrementFiltered();
				}
			} else {
				if ("repeater".equals(tool) || "proxy".equals(tool)) {
					return false;
				}
			}
			return true;
		}
	}

	static final class FileTypeFilter extends RequestFilter {
		FileTypeFilter(int filterIndex, String description) {
			super(filterIndex, description);
			setFilterStringLiterals(
					new String[] { "js", "script", "css", "png", "jpg", "jpeg", "gif", "svg", "bmp", "woff", "ico" });
		}

		@Override
		boolean hasStringLiterals() {
			return true;
		}

		boolean doFilter(ReqInfo requestInfo, RespInfo responseInfo) {
			if (isSelected()) {
				String url = requestInfo.getPath().toLowerCase();
				for (String fileType : stringLiterals) {
					if (url.endsWith(fileType.toLowerCase()) && !fileType.equals("")) {
						incrementFiltered();
						return true;
					} else if (responseInfo != null
							&& fileType.toLowerCase().equals(responseInfo.getInferredMimeType().toLowerCase())) {
						incrementFiltered();
						return true;
					}
				}
			}
			return false;
		}
	}

	static final class MethodFilter extends RequestFilter {
		MethodFilter(int filterIndex, String description) {
			super(filterIndex, description);
			setFilterStringLiterals(new String[] { "OPTIONS" });
		}

		@Override
		boolean hasStringLiterals() {
			return true;
		}

		boolean doFilter(ReqInfo requestInfo) {
			if (isSelected()) {
				String requestMethod = requestInfo.getMethod();
				for (String method : stringLiterals) {
					if (requestMethod.toLowerCase().equals(method.toLowerCase()) && !method.trim().equals("")) {
						incrementFiltered();
						return true;
					}
				}
			}
			return false;
		}
	}

	static final class StatusCodeFilter extends RequestFilter {
		StatusCodeFilter(int filterIndex, String description) {
			super(filterIndex, description);
			setFilterStringLiterals(new String[] { "304" });
		}

		@Override
		boolean hasStringLiterals() {
			return true;
		}

		boolean doFilter(RespInfo responseInfo) {
			if (isSelected() && responseInfo != null) {
				String statusCode = String.valueOf(responseInfo.getStatusCode());
				for (String stringLiteral : stringLiterals) {
					if (statusCode.equals(stringLiteral.toLowerCase()) && !stringLiteral.trim().equals("")) {
						incrementFiltered();
						return true;
					}
				}
			}
			return false;
		}
	}

	static final class PathFilter extends RequestFilter {
		PathFilter(int filterIndex, String description) {
			super(filterIndex, description);
			setFilterStringLiterals(new String[] {});
		}

		@Override
		boolean hasStringLiterals() {
			return true;
		}

		boolean doFilter(ReqInfo requestInfo) {
			if (isSelected() && requestInfo.getPath() != null) {
				String url = requestInfo.getPath().toLowerCase();
				for (String stringLiteral : stringLiterals) {
					if (url.contains(stringLiteral.toLowerCase()) && !stringLiteral.trim().equals("")) {
						incrementFiltered();
						return true;
					}
				}
			}
			return false;
		}
	}

	static final class QueryFilter extends RequestFilter {
		QueryFilter(int filterIndex, String description) {
			super(filterIndex, description);
			setFilterStringLiterals(new String[] {});
		}

		@Override
		boolean hasStringLiterals() {
			return true;
		}

		boolean doFilter(ReqInfo requestInfo) {
			if (isSelected()) {
				if (requestInfo.getQuery() != null) {
					String query = requestInfo.getQuery().toLowerCase();
					for (String stringLiteral : stringLiterals) {
						if (query.contains(stringLiteral.toLowerCase()) && !stringLiteral.trim().equals("")) {
							incrementFiltered();
							return true;
						}
					}
				}
			}
			return false;
		}
	}

	static final class GenericHelper {

		static void repeatRequests(List<Msg> messages, ConfigurationPanel configurationPanel) {
			if (configurationPanel.isPaused()) {
				configurationPanel.pauseButtonPressed();
			}
			if (!CONFIG.isRunning()) {
				configurationPanel.startStopButtonPressed();
			}
			if (CONFIG.isRunning()) {
				boolean applyFilters = Setting.getValueAsBoolean(Setting.Item.APPLY_FILTER_ON_MANUAL_REPEAT);
				for (Msg message : messages) {
					boolean isFiltered = false;
					if (applyFilters && message.request != null) {
						ReqInfo requestInfo = Http.analyzeRequest(message.request);
						RespInfo responseInfo = null;
						if (message.response != null) {
							responseInfo = Http.analyzeResponse(message.response);
						}
						for (int i = 0; i < CONFIG.getRequestFilterList().size(); i++) {
							RequestFilter filter = CONFIG.getRequestFilterAt(i);
							if (filter.filterRequest("proxy", message.service, requestInfo, responseInfo)) {
								isFiltered = true;
								break;
							}
						}
					}
					if (!isFiltered) {
						CONFIG.performAuthAnalyzerRequest(message);
					}
				}
			}
		}

		static void uiUpdateAnimation(Component component, Color animationColor) {
			Color foregroundColor = component.getForeground();
			if (component != null && foregroundColor != null && foregroundColor.getRGB() != animationColor.getRGB()) {
				component.setForeground(animationColor);
				Timer timer = new Timer(5000, e -> component.setForeground(foregroundColor));
				timer.setRepeats(false);
				timer.start();
			}
		}

		static void animateExtensionTab(MainPanel mainPanel) {
			if (mainPanel != null && mainPanel.getParent() != null
					&& mainPanel.getParent() instanceof JTabbedPane) {
				JTabbedPane tabbedPane = (JTabbedPane) mainPanel.getParent();
				for (int i = 0; i < tabbedPane.getTabCount(); i++) {
					if (tabbedPane.getTitleAt(i).equals(EXTENSION_NAME)) {
						Color animationColor = new Color(240, 110, 0);
						Color currentColor = tabbedPane.getBackgroundAt(i);
						final int id = i;
						if (currentColor != null && currentColor.getRGB() != animationColor.getRGB()) {
							tabbedPane.setBackgroundAt(i, animationColor);
							Timer timer = new Timer(5000, e -> tabbedPane.setBackgroundAt(id, currentColor));
							timer.setRepeats(false);
							timer.start();
						}
					}
				}
			}
		}

		static Color getErrorBgColor() {
			return new Color(255, 102, 102);
		}

		static String getArrayAsString(String[] array) {
			String arrayAsString = "";
			if (array != null) {
				for (String arrayPart : array) {
					if (arrayAsString.equals("")) {
						arrayAsString = arrayPart;
					} else {
						arrayAsString += ", " + arrayPart;
					}
				}
			}
			return arrayAsString;
		}

		static JFrame suiteFrame() {
			for (Frame f : Frame.getFrames()) {
				if (f.isVisible() && f instanceof JFrame) {
					return (JFrame) f;
				}
			}
			return null;
		}
	}

	static final class DataStorageProvider {

		static String getSetupAsJsonString() {
			StringBuilder sessionsArray = new StringBuilder();
			sessionsArray.append("[");
			boolean first = true;
			for (Session session : CONFIG.getSessions()) {
				if (!first) {
					sessionsArray.append(",");
				}
				first = false;
				sessionsArray.append("{");
				sessionsArray.append("\"name\":").append(quoted(session.getName())).append(",");
				sessionsArray.append("\"headersToReplace\":").append(quoted(session.getHeadersToReplace()))
						.append(",");
				sessionsArray.append("\"removeHeaders\":").append(session.isRemoveHeaders()).append(",");
				sessionsArray.append("\"headersToRemove\":").append(quoted(session.getHeadersToRemove())).append(",");
				sessionsArray.append("\"filterRequestsWithSameHeader\":").append(session.isFilterRequestsWithSameHeader())
						.append(",");
				sessionsArray.append("\"restrictToScope\":").append(session.isRestrictToScope()).append(",");
				sessionsArray.append("\"scopeUrl\":")
						.append(session.getScopeUrl() == null ? "null" : quoted(session.getScopeUrl().toString()))
						.append(",");
				sessionsArray.append("\"testCors\":").append(session.isTestCors()).append(",");
				sessionsArray.append("\"matchAndReplaceList\":[");
				boolean fm = true;
				for (MatchAndReplace mr : session.getMatchAndReplaceList()) {
					if (!fm) {
						sessionsArray.append(",");
					}
					fm = false;
					sessionsArray.append("{\"match\":").append(quoted(mr.getMatch())).append(",\"replace\":")
							.append(quoted(mr.getReplace())).append("}");
				}
				sessionsArray.append("],");
				sessionsArray.append("\"tokens\":[");
				boolean ft = true;
				for (Token token : session.getTokens()) {
					if (!ft) {
						sessionsArray.append(",");
					}
					ft = false;
					sessionsArray.append("{");
					sessionsArray.append("\"name\":").append(quoted(token.getName())).append(",");
					sessionsArray.append("\"value\":")
							.append(token.getValue() == null ? "null" : quoted(token.getValue())).append(",");
					sessionsArray.append("\"extractName\":")
							.append(token.getExtractName() == null ? "null" : quoted(token.getExtractName())).append(",");
					sessionsArray.append("\"grepFromString\":")
							.append(token.getGrepFromString() == null ? "null" : quoted(token.getGrepFromString()))
							.append(",");
					sessionsArray.append("\"grepToString\":")
							.append(token.getGrepToString() == null ? "null" : quoted(token.getGrepToString()))
							.append(",");
					sessionsArray.append("\"remove\":").append(token.isRemove()).append(",");
					sessionsArray.append("\"autoExtract\":").append(token.isAutoExtract()).append(",");
					sessionsArray.append("\"staticValue\":").append(token.isStaticValue()).append(",");
					sessionsArray.append("\"fromToString\":").append(token.isFromToString()).append(",");
					sessionsArray.append("\"promptForInput\":").append(token.isPromptForInput()).append(",");
					sessionsArray.append("\"caseSensitiveTokenName\":").append(token.isCaseSensitiveTokenName()).append(",");
					sessionsArray.append("\"addIfNotExists\":").append(token.isAddIfNotExists()).append(",");
					sessionsArray.append("\"urlEncoded\":").append(token.isUrlEncoded()).append(",");
					sessionsArray.append("\"urlDecoded\":").append(token.isUrlDecoded()).append(",");
					sessionsArray.append("\"aliases\":").append(quoted(token.getAliases())).append(",");
					sessionsArray.append("\"tokenLocationSet\":[");
					boolean fl = true;
					for (TokenLocation loc : token.getTokenLocationSet()) {
						if (!fl) {
							sessionsArray.append(",");
						}
						fl = false;
						sessionsArray.append(quoted(loc.name()));
					}
					sessionsArray.append("],");
					sessionsArray.append("\"autoExtractLocationSet\":[");
					fl = true;
					for (AutoExtractLocation loc : token.getAutoExtractLocationSet()) {
						if (!fl) {
							sessionsArray.append(",");
						}
						fl = false;
						sessionsArray.append(quoted(loc.name()));
					}
					sessionsArray.append("],");
					sessionsArray.append("\"fromToExtractLocationSet\":[");
					fl = true;
					for (FromToExtractLocation loc : token.getFromToExtractLocationSet()) {
						if (!fl) {
							sessionsArray.append(",");
						}
						fl = false;
						sessionsArray.append(quoted(loc.name()));
					}
					sessionsArray.append("]");
					sessionsArray.append("}");
				}
				sessionsArray.append("]");
				sessionsArray.append("}");
			}
			sessionsArray.append("]");
			StringBuilder filterArray = new StringBuilder();
			filterArray.append("[");
			boolean ff = true;
			for (RequestFilter filter : CONFIG.getRequestFilterList()) {
				if (!ff) {
					filterArray.append(",");
				}
				ff = false;
				filterArray.append(filter.toJson());
			}
			filterArray.append("]");
			return "{\"sessions\":" + sessionsArray + ",\"filters\":" + filterArray + "}";
		}

		static String quoted(String s) {
			return "\"" + Json.esc(s) + "\"";
		}

		static void saveSetup() {
			Setting.settings.set("authanalyzer.setup", getSetupAsJsonString());
		}

		static String loadSetup() {
			return Setting.settings.get("authanalyzer.setup", null);
		}
	}

	static final class HintCheckBox extends JPanel {

		private static final long serialVersionUID = -1192483759892519805L;
		private final JCheckBox checkBox;
		private final JDialog dialog = new JDialog();
		private final JLabel textLabel = new JLabel();

		HintCheckBox(String text) {
			checkBox = new JCheckBox(text);
			setup("");
		}

		HintCheckBox(String text, String hint) {
			checkBox = new JCheckBox(text);
			setup(hint);
		}

		HintCheckBox(String text, boolean selected, String hint) {
			checkBox = new JCheckBox(text, selected);
			setup(hint);
		}

		private void setup(String hint) {
			BoxLayout layout = new BoxLayout(this, BoxLayout.X_AXIS);
			setLayout(layout);
			setAlignmentX(JPanel.LEFT_ALIGNMENT);
			add(checkBox);
			add(Box.createRigidArea(new Dimension(5, 0)));
			JLabel iconLabel = new JLabel("\u24D8");
			add(iconLabel);
			dialog.setUndecorated(true);
			setHint(hint);
			textLabel.setBorder(BorderFactory
					.createCompoundBorder(new LineBorder(Color.LIGHT_GRAY, 1, true), new EmptyBorder(3, 3, 3, 3)));
			dialog.add(textLabel);
			iconLabel.addMouseListener(new MouseAdapter() {
				@Override
				public void mouseEntered(MouseEvent e) {
					dialog.repaint();
					dialog.pack();
					int xPos = (int) iconLabel.getLocationOnScreen().getX() + iconLabel.getWidth();
					int yPos = (int) iconLabel.getLocationOnScreen().getY() + iconLabel.getHeight();
					dialog.setLocation(new java.awt.Point(xPos, yPos));
					dialog.setVisible(true);
					GraphicsDevice[] devices = GraphicsEnvironment.getLocalGraphicsEnvironment().getScreenDevices();
					int leftDisplayBorder = Stream.of(devices).map(GraphicsDevice::getDefaultConfiguration)
							.map(GraphicsConfiguration::getBounds).mapToInt(bounds -> bounds.x + bounds.width).max()
							.orElse(0);
					int rightPoint = (int) dialog.getLocationOnScreen().getX() + dialog.getWidth();
					while (rightPoint > leftDisplayBorder) {
						rightPoint = rightPoint - 10;
						xPos = xPos - 10;
					}
					dialog.setLocation(new java.awt.Point(xPos, yPos));
				}

				@Override
				public void mouseExited(MouseEvent e) {
					dialog.setVisible(false);
				}
			});
		}

		void setHint(String hint) {
			textLabel.setText(hint);
			textLabel.putClientProperty("html.disable", null);
		}

		void addActionListener(java.awt.event.ActionListener l) {
			checkBox.addActionListener(l);
		}

		String getText() {
			return checkBox.getText();
		}

		void setText(String text) {
			checkBox.setText(text);
		}

		boolean isSelected() {
			return checkBox.isSelected();
		}

		void setSelected(boolean selected) {
			checkBox.setSelected(selected);
		}
	}

	static final class PlaceholderTextArea extends JTextArea {

		private static final long serialVersionUID = 5734794485649557381L;
		private String placeholder;

		PlaceholderTextArea() {
			super();
			init();
		}

		PlaceholderTextArea(int rows, int columns) {
			super(rows, columns);
			init();
		}

		@Override
		public JToolTip createToolTip() {
			JToolTip tip = new JToolTip();
			tip.setComponent(this);
			tip.putClientProperty("html.disable", null);
			return tip;
		}

		private void init() {
			setBorder(BorderFactory.createCompoundBorder(BorderFactory.createLineBorder(Color.LIGHT_GRAY),
					BorderFactory.createEmptyBorder(2, 5, 2, 5)));
			setLineWrap(true);
		}

		@Override
		protected void paintComponent(final Graphics pG) {
			super.paintComponent(pG);
			if (placeholder == null || placeholder.length() == 0 || getText().length() > 0) {
				return;
			}
			final Graphics2D g = (Graphics2D) pG;
			g.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
			g.setColor(getDisabledTextColor());
			g.drawString(placeholder, getInsets().left, pG.getFontMetrics().getMaxAscent() + getInsets().top);
		}

		void setPlaceholder(String placeholder) {
			this.placeholder = placeholder;
		}

		String getPlaceholder() {
			return placeholder;
		}
	}

	static final class PlaceholderTextField extends JTextField {

		private static final long serialVersionUID = 5734794485649557381L;
		private String placeholder;

		PlaceholderTextField() {
			super();
		}

		PlaceholderTextField(final int columns) {
			super(columns);
		}

		@Override
		protected void paintComponent(final Graphics pG) {
			super.paintComponent(pG);
			if (placeholder == null || placeholder.length() == 0 || getText().length() > 0) {
				return;
			}
			final Graphics2D g = (Graphics2D) pG;
			g.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
			g.setColor(getDisabledTextColor());
			g.drawString(placeholder, getInsets().left, pG.getFontMetrics().getMaxAscent() + getInsets().top);
		}

		void setPlaceholder(String placeholder) {
			this.placeholder = placeholder;
		}

		String getPlaceholder() {
			return placeholder;
		}
	}

	static final class MainPanel extends JPanel {

		private static final long serialVersionUID = -8438576029794021570L;
		final ConfigurationPanel configurationPanel;
		final CenterPanel centerPanel;
		private final JSplitPane splitPane;

		MainPanel() {
			setLayout(new BorderLayout(10, 10));
			setBorder(new EmptyBorder(5, 5, 5, 5));
			centerPanel = new CenterPanel(this);
			configurationPanel = new ConfigurationPanel(this);
			JScrollPane scrollPane = new JScrollPane(configurationPanel);
			scrollPane.getVerticalScrollBar().setUnitIncrement(20);
			splitPane = new JSplitPane(JSplitPane.VERTICAL_SPLIT, scrollPane, centerPanel);
			splitPane.setDividerSize(5);
			add(splitPane, BorderLayout.CENTER);
			configurationPanel.loadAutoStoredData();
		}

		void updateDividerLocation() {
			double configPanelHeight = configurationPanel.getPreferredSize().getHeight();
			double currentSize = getSize().getHeight();
			double relation = configPanelHeight / currentSize;
			if (relation > 0.0 && relation < 1.0) {
				splitPane.setDividerLocation(relation);
			} else {
				splitPane.setResizeWeight(0.2d);
			}
		}

		CenterPanel getCenterPanel() {
			return centerPanel;
		}

		ConfigurationPanel getConfigurationPanel() {
			return configurationPanel;
		}
	}

	static final class SessionTabbedPane extends JTabbedPane {

		private static final long serialVersionUID = -2210225276859158505L;
		private NewSessionListener newSessionListener = null;
		private CloneSessionListener cloneSessionListener = null;
		private RenameSessionListener renameSessionListener = null;
		private DeleteSessionListener deleteSessionListener = null;
		private boolean modifEnabled = true;

		interface NewSessionListener {
			void newSession();
		}

		interface CloneSessionListener {
			void cloneSession();
		}

		interface RenameSessionListener {
			void renameSession(String currentName);
		}

		interface DeleteSessionListener {
			void deleteSession(String sessionTitle);
		}

		SessionTabbedPane() {
			super();
			addTabNewSession();
		}

		void addNewSessionListener(NewSessionListener listener) {
			this.newSessionListener = listener;
		}

		void addCloneSessionListener(CloneSessionListener listener) {
			this.cloneSessionListener = listener;
		}

		void addRenameSessionListener(RenameSessionListener listener) {
			this.renameSessionListener = listener;
		}

		void addDeleteSessionListener(DeleteSessionListener listener) {
			this.deleteSessionListener = listener;
		}

		void setModifEnabled(boolean modifEnabled) {
			this.modifEnabled = modifEnabled;
		}

		@Override
		public void setTitleAt(int index, String title) {
			super.setTitleAt(index, title);
			setTabComponentAt(index, new SessionTab(null, title, index));
		}

		public void addTab(String title, Component component) {
			int index = getTabCount() - 1;
			insertTab(title, null, component, null, index);
			setTabComponentAt(index, new SessionTab(component, title, index));
			getTabComponentAt(index).addMouseListener(new MouseAdapter() {
				@Override
				public void mouseClicked(MouseEvent e) {
					setSelectedIndex(index);
				}
			});
		}

		@Override
		public void removeAll() {
			super.removeAll();
			addTabNewSession();
		}

		void addTabNewSession() {
			String text = "...";
			int location = getTabCount();
			insertTab(text, null, null, null, location);
			setTabComponentAt(location, new AddSessionTab(null, text));
			setEnabledAt(location, false);
		}

		class SessionTab extends JPanel {

			private static final long serialVersionUID = 3898047768157638854L;

			SessionTab(final Component tab, String title, int index) {
				FlowLayout flowLayout = new FlowLayout(FlowLayout.CENTER, 3, 3);
				setLayout(flowLayout);
				JLabel titleLabel = new JLabel(title + " ");
				add(titleLabel);
				titleLabel.setToolTipText("Rename Session");
				titleLabel.addMouseListener(new MouseAdapter() {
					@Override
					public void mouseClicked(MouseEvent e) {
						setSelectedIndex(index);
						if (e.getClickCount() == 2 && canModify()) {
							if (renameSessionListener != null) {
								renameSessionListener.renameSession(title);
							}
						}
					}
				});
				JButton deleteButton = new JButton("X");
				deleteButton.setMargin(new Insets(0, 0, 0, 0));
				deleteButton.setToolTipText("Delete Session");
				deleteButton.addActionListener(e -> {
					if (canModify() && deleteSessionListener != null) {
						deleteSessionListener.deleteSession(title);
					}
				});
				add(deleteButton);
			}
		}

		class AddSessionTab extends JPanel {

			private static final long serialVersionUID = 9025776536297919810L;

			AddSessionTab(final Component tab, String title) {
				setOpaque(false);
				FlowLayout flowLayout = new FlowLayout(FlowLayout.CENTER, 3, 3);
				setLayout(flowLayout);
				JLabel titleLabel = new JLabel(title);
				add(titleLabel);
				titleLabel.addMouseListener(new MouseAdapter() {
					@Override
					public void mouseReleased(MouseEvent event) {
						JPopupMenu contextMenu = new JPopupMenu();
						JMenuItem newSessionItem = new JMenuItem("Add New Session");
						newSessionItem.addActionListener(e -> {
							if (canModify() && newSessionListener != null) {
								newSessionListener.newSession();
							}
						});
						contextMenu.add(newSessionItem);
						JMenuItem cloneSessionItem = new JMenuItem("Clone Selected Session");
						cloneSessionItem.addActionListener(e -> {
							if (canModify() && cloneSessionListener != null) {
								cloneSessionListener.cloneSession();
							}
						});
						contextMenu.add(cloneSessionItem);
						contextMenu.show(event.getComponent(), event.getX(), event.getY());
					}
				});
			}
		}

		boolean canModify() {
			if (!modifEnabled) {
				JOptionPane.showMessageDialog(this, "Auth Analyzer running...\nCurrently no modifications possible!\n",
						"Modification not possible", JOptionPane.WARNING_MESSAGE);
				return false;
			}
			return true;
		}
	}

	static final class SessionPanel extends JPanel {

		private static final long serialVersionUID = 1L;
		private final int textFieldWidth = 70;
		private String sessionName = "";
		final PlaceholderTextArea headersToReplaceText = new PlaceholderTextArea(3, textFieldWidth);
		private final HintCheckBox removeHeaders;
		private final JCheckBox filterRequestsWithSameHeader;
		private final HintCheckBox restrictToScope;
		private final HintCheckBox testCors;
		private final JLabel headerToRemoveLabel = new JLabel("Header(s) to Remove");
		private final PlaceholderTextArea headersToRemoveText = new PlaceholderTextArea(3, textFieldWidth);
		private final JLabel restrictToScopeLabel = new JLabel("Restrict to Scope");
		private final PlaceholderTextField restrictToScopeText = new PlaceholderTextField();
		private final JButton matchAndReplaceButton;
		private final JPanel sessionPanel = new JPanel();
		final StatusPanel statusPanel = new StatusPanel();
		private final GridBagConstraints c = new GridBagConstraints();
		private final ArrayList<TokenPanel> tokenPanels = new ArrayList<>();
		private ArrayList<MatchAndReplace> matchAndReplaceList = new ArrayList<>();
		private final MainPanel mainPanel;

		SessionPanel(String sessionName, MainPanel mainPanel) {
			this.sessionName = sessionName;
			this.mainPanel = mainPanel;
			sessionPanel.setLayout(new GridBagLayout());
			c.gridx = 0;
			c.anchor = GridBagConstraints.WEST;
			c.fill = GridBagConstraints.HORIZONTAL;
			c.gridwidth = 4;
			c.weighty = 1;

			statusPanel.setVisible(false);
			add(statusPanel, c);
			setupContextMenu();

			JLabel headerToReplaceLabel = new JLabel("Header(s) to Replace");
			c.gridy = 0;
			sessionPanel.add(headerToReplaceLabel, c);
			headersToReplaceText.setAlignmentX(Component.LEFT_ALIGNMENT);
			headersToReplaceText.setPlaceholder("Cookie: Session=d3c2b484-5fed-11eb-ae93-0242ac130002;");
			c.gridy++;
			sessionPanel.add(headersToReplaceText, c);
			headersToReplaceText.setToolTipText(
					"<html>eg:<br>Cookie: session=06q7c9fj33rhb72f6qb60f52s6<br>AnyHeader: key=value</html>");
			headersToReplaceText.putClientProperty("html.disable", null);
			removeHeaders = new HintCheckBox("Remove Header(s)", false, "The defined Headers will be removed");
			c.gridwidth = 1;
			c.insets = new Insets(5, 0, 0, 20);
			c.gridy++;
			sessionPanel.add(removeHeaders, c);

			filterRequestsWithSameHeader = new JCheckBox("Filter requests with same header(s)", false);
			c.gridx = 1;
			restrictToScope = new HintCheckBox("Restrict to Scope", false,
					"Session will only be repeated for defined Scope / Path");
			c.gridx = 2;
			sessionPanel.add(restrictToScope, c);

			testCors = new HintCheckBox("Test CORS", false, "HTTP Method will be set to OPTIONS");
			c.gridx = 3;
			sessionPanel.add(testCors, c);

			c.gridwidth = 4;
			c.gridx = 0;
			c.gridy++;
			headerToRemoveLabel.setVisible(false);
			sessionPanel.add(headerToRemoveLabel, c);
			c.gridy++;
			c.insets = new Insets(0, 0, 0, 0);
			headersToRemoveText.setPlaceholder("Cookie:");
			headersToRemoveText.setVisible(false);
			sessionPanel.add(headersToRemoveText, c);
			removeHeaders.addActionListener(e -> updateGui());

			c.gridy++;
			c.insets = new Insets(5, 0, 0, 0);
			restrictToScopeLabel.setVisible(false);
			sessionPanel.add(restrictToScopeLabel, c);
			c.gridy++;
			c.insets = new Insets(0, 0, 0, 0);
			restrictToScopeText.setPlaceholder("https://restrict_to_this.domain/restrict/to/this/path");
			restrictToScopeText.setVisible(false);
			sessionPanel.add(restrictToScopeText, c);
			restrictToScope.addActionListener(e -> updateGui());

			c.gridy++;
			c.insets = new Insets(5, 0, 0, 0);
			sessionPanel.add(new JSeparator(), c);

			JPanel buttonPanel = new JPanel();
			JButton addTokenButton = new JButton("Add Parameter");
			addTokenButton.addActionListener(e -> addToken());
			buttonPanel.add(addTokenButton);
			matchAndReplaceButton = new JButton("Match and Replace");
			matchAndReplaceButton.addActionListener(e -> new MatchAndReplaceDialog(this));
			buttonPanel.add(matchAndReplaceButton);
			JButton infoButton = new JButton("?");
			infoButton.addActionListener(e -> {
				try {
					Desktop.getDesktop().browse(new URI(URL_GITHUB_PARAMETER_HELP));
				} catch (Exception e1) {
					JOptionPane.showMessageDialog(this, "Browser can not be opened.", "Error",
							JOptionPane.WARNING_MESSAGE);
				}
			});
			buttonPanel.add(infoButton);
			c.gridy++;
			c.fill = GridBagConstraints.VERTICAL;
			sessionPanel.add(buttonPanel, c);
			c.insets = new Insets(0, 0, 0, 0);
			add(sessionPanel);
		}

		private void updateGui() {
			if (removeHeaders.isSelected()) {
				headerToRemoveLabel.setVisible(true);
				headersToRemoveText.setVisible(true);
			} else {
				headerToRemoveLabel.setVisible(false);
				headersToRemoveText.setVisible(false);
			}
			if (restrictToScope.isSelected()) {
				restrictToScopeLabel.setVisible(true);
				restrictToScopeText.setVisible(true);
			} else {
				restrictToScopeLabel.setVisible(false);
				restrictToScopeText.setVisible(false);
			}
			revalidate();
			mainPanel.updateDividerLocation();
		}

		void updateMatchAndReplaceButtonText() {
			if (matchAndReplaceList.size() > 0) {
				matchAndReplaceButton.setText("Match and Replace (" + matchAndReplaceList.size() + ")");
			} else {
				matchAndReplaceButton.setText("Match and Replace");
			}
		}

		void setRunning() {
			statusPanel.setVisible(true);
			sessionPanel.setVisible(false);
		}

		void setStopped() {
			statusPanel.setVisible(false);
			sessionPanel.setVisible(true);
		}

		TokenPanel addToken() {
			TokenPanel tokenPanel = new TokenPanel();
			if (tokenPanels.size() > 0) {
				tokenPanel.setHeaderVisible(false);
			}
			tokenPanels.add(tokenPanel);
			c.gridy++;
			sessionPanel.add(tokenPanel, c);
			sessionPanel.revalidate();

			tokenPanel.getRemoveButton().addActionListener(e -> {
				sessionPanel.remove(tokenPanel);
				tokenPanels.remove(tokenPanel);
				if (tokenPanels.size() > 0) {
					tokenPanels.get(0).setHeaderVisible(true);
				}
				revalidate();
				mainPanel.updateDividerLocation();
			});
			mainPanel.updateDividerLocation();
			return tokenPanel;
		}

		TokenPanel addToken(String name) {
			TokenPanel tokenPanel = addToken();
			tokenPanel.setTokenName(name);
			tokenPanel.setAutoExtractFieldName(name);
			return tokenPanel;
		}

		TokenPanel addToken(Token token) {
			TokenPanel tokenPanel = addToken(token.getName());
			tokenPanel.setTokenLocationSet(token.getTokenLocationSet());
			tokenPanel.setAutoExtractLocationSet(token.getAutoExtractLocationSet());
			tokenPanel.setFromToExtractLocationSet(token.getFromToExtractLocationSet());
			tokenPanel.setCaseSensitiveTokenName(token.isCaseSensitiveTokenName());
			tokenPanel.setIsRemoveToken(token.isRemove());
			tokenPanel.setAddTokenIfNotExists(token.isAddIfNotExists());
			if (token.isAutoExtract()) {
				tokenPanel.setAutoExtractFieldName(token.getExtractName());
			}
			if (token.isStaticValue()) {
				tokenPanel.setStaticTokenValue(token.getValue());
			}
			if (token.isFromToString()) {
				tokenPanel.setFromToString(token.getGrepFromString(), token.getGrepToString());
			}
			if (token.isPromptForInput()) {
				tokenPanel.setPromptForInput();
			}
			return tokenPanel;
		}

		boolean tokensValid() {
			ArrayList<String> tokenNames = new ArrayList<>();
			for (TokenPanel tokenPanel : tokenPanels) {
				tokenPanel.setDefaultColorAllTextFields();
				if (tokenPanel.getTokenName().equals("")) {
					tokenPanel.setRedColorNameTextField();
					showValidationFailedDialog(
							"You are not allowed to use empty parameter names\nAffected Session: " + getSessionName());
					return false;
				}
				if (tokenPanel.isAutoExtract() && tokenPanel.getAutoExtractFieldName().equals("")) {
					tokenPanel.setRedColorGenericTextField();
					showValidationFailedDialog("You are not allowed to use an empty \"Extract Field Name\"\nAffected Session: "
							+ getSessionName() + "\nAffected Parameter: " + tokenPanel.getTokenName());
					return false;
				}
				if (tokenPanel.isFromToString() && tokenPanel.getFromToStringArray() == null) {
					tokenPanel.setRedColorGenericTextField();
					showValidationFailedDialog("\"From To String\" not correctly formatted\nAffected Session: "
							+ getSessionName() + "\nAffected Parameter: " + tokenPanel.getTokenName());
					tokenPanel.setGenericTextFieldText("from [] to []");
					return false;
				}
				if (tokenNames.contains(tokenPanel.getTokenName())) {
					tokenPanel.setRedColorNameTextField();
					showValidationFailedDialog(
							"You are not allowed to use duplicated parameter names\nAffected Session: "
									+ getSessionName() + "\nAffected Parameter: " + tokenPanel.getTokenName());
					return false;
				}
				tokenNames.add(tokenPanel.getTokenName());
			}
			return true;
		}

		boolean isHeaderValid() {
			headersToReplaceText.setBackground(UIManager.getColor("TextArea.background"));
			if (headersToReplaceText.getText().equals("")) {
				return true;
			}
			boolean valid = true;
			String[] headerLines = headersToReplaceText.getText().replace("\r", "").split("\n");
			if (headerLines.length == 0) {
				valid = false;
			}
			for (String header : headerLines) {
				String[] keyValueSplit = header.split(":");
				if (keyValueSplit.length < 2) {
					valid = false;
				}
			}
			if (!valid) {
				showValidationFailedDialog(
						"The definied Header(s) to replace are not valid. \nAffected Session: " + getSessionName());
				headersToReplaceText.setBackground(GenericHelper.getErrorBgColor());
				return false;
			} else {
				return true;
			}
		}

		boolean isScopeValid() {
			restrictToScopeText.setBackground(UIManager.getColor("TextField.background"));
			if (restrictToScope.isSelected()) {
				try {
					new java.net.URL(restrictToScopeText.getText());
				} catch (Exception e) {
					showValidationFailedDialog(
							"The definied scope URL is not valid\nAffected Session: " + getSessionName());
					restrictToScopeText.setBackground(GenericHelper.getErrorBgColor());
					return false;
				}
			}
			return true;
		}

		void setMatchAndReplaceList(ArrayList<MatchAndReplace> matchAndReplaceList) {
			this.matchAndReplaceList = matchAndReplaceList;
			updateMatchAndReplaceButtonText();
		}

		ArrayList<MatchAndReplace> getMatchAndReplaceList() {
			return matchAndReplaceList;
		}

		URL getScopeUrl() {
			if (restrictToScope.isSelected()) {
				try {
					return new java.net.URL(restrictToScopeText.getText());
				} catch (Exception e) {
					return null;
				}
			}
			return null;
		}

		private void showValidationFailedDialog(String text) {
			JOptionPane.showMessageDialog(this, text, "Validation Failed", JOptionPane.WARNING_MESSAGE);
		}

		private void setupContextMenu() {
			headersToReplaceText.addMouseListener(new MouseAdapter() {
				@Override
				public void mouseReleased(MouseEvent event) {
					if (event.getButton() == MouseEvent.BUTTON3 && headersToReplaceText.getSelectedText() != null
							&& tokenPanels.size() > 0) {
						JPopupMenu contextMenu = new JPopupMenu();
						for (TokenPanel tokenPanel : tokenPanels) {
							JMenuItem item = new JMenuItem("Set Insertion Point for " + tokenPanel.getTokenName());
							String textWithReplacement = headersToReplaceText.getText().substring(0,
									headersToReplaceText.getSelectionStart())
									+ INSERTION_POINT_IDENTIFIER + tokenPanel.getTokenName()
									+ INSERTION_POINT_IDENTIFIER
									+ headersToReplaceText.getText().substring(headersToReplaceText.getSelectionEnd());
							item.addActionListener(e -> headersToReplaceText.setText(textWithReplacement));
							contextMenu.add(item);
						}
						contextMenu.show(event.getComponent(), event.getX(), event.getY());
					} else {
						super.mouseReleased(event);
					}
				}
			});
		}

		StatusPanel getStatusPanel() {
			return statusPanel;
		}

		String getHeadersToReplaceText() {
			return headersToReplaceText.getText();
		}

		void setHeadersToReplaceText(String text) {
			this.headersToReplaceText.setText(text);
		}

		String getHeadersToRemoveText() {
			return headersToRemoveText.getText();
		}

		void setHeadersToRemoveText(String text) {
			this.headersToRemoveText.setText(text);
		}

		void appendHeadersToReplaceText(String selectedText) {
			if (getHeadersToReplaceText().endsWith("\n") || getHeadersToReplaceText().equals("")) {
				setHeadersToReplaceText(getHeadersToReplaceText() + selectedText);
			} else {
				setHeadersToReplaceText(getHeadersToReplaceText() + "\n" + selectedText);
			}
		}

		boolean isRemoveHeaders() {
			return removeHeaders.isSelected();
		}

		void setRemoveHeaders(boolean removeHeaders) {
			this.removeHeaders.setSelected(removeHeaders);
			updateGui();
		}

		boolean isFilterRequestsWithSameHeader() {
			return filterRequestsWithSameHeader.isSelected();
		}

		void setFilterRequestsWithSameHeader(boolean filterRequestsWithSameHeader) {
			this.filterRequestsWithSameHeader.setSelected(filterRequestsWithSameHeader);
		}

		boolean isRestrictToScope() {
			return restrictToScope.isSelected();
		}

		void setTestCors(boolean testCors) {
			this.testCors.setSelected(testCors);
		}

		boolean isTestCors() {
			return testCors.isSelected();
		}

		void setRestrictToScope(boolean restrictToScope) {
			this.restrictToScope.setSelected(restrictToScope);
			updateGui();
		}

		void setRestrictToScopeText(String text) {
			this.restrictToScopeText.setText(text);
		}

		String getRestrictToScopeText() {
			return restrictToScopeText.getText();
		}

		ArrayList<TokenPanel> getTokenPanelList() {
			return tokenPanels;
		}

		String getSessionName() {
			return sessionName;
		}

		void setSessionName(String sessionName) {
			this.sessionName = sessionName;
		}
	}

	static final class StatusPanel extends JPanel {

		private static final long serialVersionUID = -4518448060103739997L;
		private final JLabel headerLabel = new JLabel("<html><strong>Header(s) to Replace</strong></html>");
		private final JLabel headerToReplaceValue = new JLabel("");
		private final JLabel headerRemoveLabel = new JLabel("<html><strong>Header(s) to Remove</strong></html>");
		private final JLabel headerToRemoveValue = new JLabel("");
		private final JLabel amountOfFilteredRequestsLabel = new JLabel("");
		private final String SESSION_STARTED_TEXT = "<html><span style='color:green; font-weight: bold'>&#x26AB;</span> Session Running</html>";
		private final String SESSION_PAUSED_TEXT = "<html><span style='color:orange; font-weight: bold'>&#x26AB;</span> Session Paused</html>";
		private boolean running = true;
		private final HashMap<String, JLabel> tokenLabelMap = new HashMap<>();
		private final HashMap<String, JButton> refreshButtonMap = new HashMap<>();
		private final HashMap<String, JButton> eraseButtonMap = new HashMap<>();
		private int amountOfFilteredRequests = 0;

		void init(Session session) {
			removeAll();
			amountOfFilteredRequests = 0;
			setLayout(new GridBagLayout());
			GridBagConstraints c = new GridBagConstraints();
			c.gridy = 0;
			c.gridx = 0;
			c.anchor = GridBagConstraints.WEST;
			c.insets = new Insets(10, 0, 0, 0);
			headerLabel.putClientProperty("html.disable", null);
			add(headerLabel, c);

			c.gridx = 1;
			c.anchor = GridBagConstraints.NORTH;
			amountOfFilteredRequestsLabel.setText("");
			add(amountOfFilteredRequestsLabel, c);

			c.gridwidth = 2;
			c.gridx = 2;
			c.anchor = GridBagConstraints.WEST;
			JButton onOffSwitch = new JButton(SESSION_STARTED_TEXT);
			onOffSwitch.putClientProperty("html.disable", null);
			if (!running) {
				onOffSwitch.setText(SESSION_PAUSED_TEXT);
			}
			onOffSwitch.addActionListener(e -> {
				if (running) {
					onOffSwitch.setText(SESSION_PAUSED_TEXT);
					running = false;
				} else {
					onOffSwitch.setText(SESSION_STARTED_TEXT);
					running = true;
				}
			});
			add(onOffSwitch, c);

			c.gridwidth = 4;
			c.gridx = 0;
			c.gridy++;
			c.insets = new Insets(5, 0, 0, 0);
			headerToReplaceValue.putClientProperty("html.disable", null);
			add(headerToReplaceValue, c);
			if (session.getHeadersToReplace().equals("")) {
				headerLabel.setText("                                  ");
				headerToReplaceValue.setVisible(false);
			} else {
				headerToReplaceValue.setText(format(session.getHeadersToReplace()));
				headerLabel.setText("<html><p><strong>Header(s) to Replace</strong></html>");
				headerLabel.putClientProperty("html.disable", null);
				headerToReplaceValue.setVisible(true);
			}

			if (session.isRemoveHeaders()) {
				c.gridy++;
				c.insets = new Insets(10, 0, 0, 0);
				headerRemoveLabel.putClientProperty("html.disable", null);
				add(headerRemoveLabel, c);
				c.insets = new Insets(5, 0, 0, 0);
				c.gridy++;
				headerToRemoveValue.putClientProperty("html.disable", null);
				add(headerToRemoveValue, c);
				if (session.getHeadersToRemove().equals("")) {
					headerToRemoveValue.setText("No Headers specified");
				} else {
					headerToRemoveValue.setText(format(session.getHeadersToRemove()));
				}
			}

			c.insets = new Insets(10, 0, 0, 0);
			c.gridy++;
			c.fill = GridBagConstraints.HORIZONTAL;
			if (session.getTokens().size() == 0) {
				JLabel dummyLabel = new JLabel("<html><p style='width:490px'>&nbsp;</p></html>");
				dummyLabel.putClientProperty("html.disable", null);
				c.gridwidth = 2;
				c.gridx = 0;
				add(dummyLabel, c);
			}
			for (Token token : session.getTokens()) {
				c.gridwidth = 2;
				c.gridx = 0;
				c.anchor = GridBagConstraints.WEST;
				JLabel tokenLabel = new JLabel(getTokenText(token));
				tokenLabel.putClientProperty("html.disable", null);
				tokenLabelMap.put(token.getName(), tokenLabel);
				add(tokenLabel, c);
				if (token.isAutoExtract() || token.isFromToString()) {
					c.gridx = 2;
					c.gridwidth = 1;
					c.fill = GridBagConstraints.NONE;
					JButton renewButton = new JButton("\u27F3");
					renewButton.setToolTipText("Refresh Value");
					refreshButtonMap.put(token.getName(), renewButton);
					if (token.getRequestResponse() == null) {
						renewButton.setEnabled(false);
					}
					renewButton.addActionListener(e -> {
						if (token.getRequestResponse() != null) {
							CONFIG.performAuthAnalyzerRequest(token.getRequestResponse());
						}
					});
					add(renewButton, c);
					JButton eraseButton = new JButton("\u232B");
					eraseButton.setToolTipText("Erase Value");
					eraseButtonMap.put(token.getName(), eraseButton);
					if (token.getValue() == null) {
						eraseButton.setEnabled(false);
					}
					eraseButton.addActionListener(e -> {
						token.setValue(null);
						updateTokenStatus(token);
					});
					c.insets = new Insets(10, 10, 0, 0);
					c.gridx = 3;
					add(eraseButton, c);
					c.insets = new Insets(10, 0, 0, 0);
				}
				c.gridy++;
			}
			if (session.getMatchAndReplaceList().size() > 0) {
				c.gridwidth = 2;
				c.gridx = 0;
				JLabel matchLabel = new JLabel("<html><strong>Match:</strong></html>");
				matchLabel.putClientProperty("html.disable", null);
				add(matchLabel, c);
				c.gridx = 1;
				JLabel replaceLabel = new JLabel("<html><strong>Replace:</strong></html>");
				replaceLabel.putClientProperty("html.disable", null);
				add(replaceLabel, c);
				c.gridy++;
				c.insets = new Insets(5, 0, 0, 0);
			}
			for (MatchAndReplace matchAndReplace : session.getMatchAndReplaceList()) {
				c.gridx = 0;
				add(new JLabel(formatMatchAndReplaceText(matchAndReplace.getMatch())), c);
				c.gridx = 1;
				add(new JLabel(formatMatchAndReplaceText(matchAndReplace.getReplace())), c);
				c.gridy++;
			}
		}

		private String getTokenText(Token token) {
			String tokenInfo = "";
			if (token.isAutoExtract()) {
				tokenInfo = "Auto Extract Value";
			}
			if (token.isStaticValue()) {
				tokenInfo = "Static Value";
			}
			if (token.isFromToString()) {
				tokenInfo = "Extract value from[" + token.getGrepFromString().replace("<", "&lt;") + "] to ["
						+ token.getGrepToString().replace("<", "&lt;") + "]";
			}
			if (token.isPromptForInput()) {
				tokenInfo = "Prompt for Input";
			}
			if (token.isRemove()) {
				tokenInfo = "Remove Parameter";
			}
			if (token.isAutoExtract() || token.isFromToString()) {
				if (token.getValue() != null) {
					SimpleDateFormat sdf = new SimpleDateFormat("HH:mm:ss");
					String timestamp = sdf.format(new Date());
					tokenInfo += " - Last extracted at " + timestamp;
				}
			}
			String tokenValue = "<span>Value: <code>null</code></span>";
			if (token.getValue() != null) {
				String value;
				if (token.getValue().length() > 80) {
					value = token.getValue().substring(0, 80) + "...";
				} else {
					value = token.getValue();
				}
				if (token.isFromToString() || token.isAutoExtract()) {
					tokenValue = "Value: <code style='color:green'>" + value.replace("<", "&lt;") + "</code>";
				} else {
					tokenValue = "Value: <code style='color:blue'>" + value.replace("<", "&lt;") + "</code>";
				}
			}
			if (token.isRemove()) {
				tokenValue = "Value: <code style='color:red'>[Remove Parameter]</code>";
			}
			return "<html><p style='width:500px'><strong>" + token.getName().replace("<", "&lt;").replace("\n", "<br>")
					+ "</strong> (" + tokenInfo + ")</p> <p style='width:500px'>"
					+ tokenValue.replace("\n", "<br>") + "</p></html>";
		}

		private String format(String text) {
			String htmlString = "<html><p style='width:600px'>";
			for (String line : text.split("\n")) {
				int maxLength = 100;
				if (line.length() > maxLength) {
					htmlString += line.substring(0, maxLength) + "...";
				} else {
					htmlString += line;
				}
				htmlString += "<br>";
			}
			htmlString += "</p></html>";
			return htmlString;
		}

		private String formatMatchAndReplaceText(String text) {
			if (text.length() > 18) {
				return text.substring(0, 15) + "...";
			}
			return text;
		}

		boolean isRunning() {
			return running;
		}

		void incrementAmountOfFitleredRequests() {
			amountOfFilteredRequests++;
			amountOfFilteredRequestsLabel.setText("Amount of Filtered Requests: " + amountOfFilteredRequests);
			GenericHelper.uiUpdateAnimation(amountOfFilteredRequestsLabel, Color.RED);
		}

		void updateTokenStatus(Token token) {
			JLabel tokenLabel = tokenLabelMap.get(token.getName());
			if (tokenLabel == null) {
				return;
			}
			tokenLabel.putClientProperty("html.disable", null);
			tokenLabel.setText(getTokenText(token));
			GenericHelper.uiUpdateAnimation(tokenLabel, new Color(0, 153, 0));
			if (token.getValue() != null) {
				if (refreshButtonMap.get(token.getName()) != null) {
					refreshButtonMap.get(token.getName()).setEnabled(true);
				}
				if (eraseButtonMap.get(token.getName()) != null) {
					eraseButtonMap.get(token.getName()).setEnabled(true);
				}
			}
		}
	}

	static final class TokenPanel extends JPanel {

		private static final long serialVersionUID = 7682542523017826799L;
		final String OPTION_AUTO_EXTRACT = "Auto Extract";
		final String OPTION_STATIC_VALUE = "Static Value";
		final String OPTION_FROM_TO_STRING = "From To String";
		final String OPTION_PROMPT_FOR_INPUT = "Prompt for Input";
		private final String PLACEHOLDER_STATIC_VALUE = "Enter Static Value...";
		private final String PLACEHOLDER_FROM_TO_STRING = "from [] to []";
		private final String TOOLTIP_EXTRACT_TOKEN_NAME = "<html>Name of the Parameter for which the static / extracted value will be replaced.<br>Respected Parameter locations: <strong>Path, URL, Body, Cookie</strong>.</html>";
		private final String TOOLTIP_VALUE_EXTRACTION = "<html>Defines how the Parameter value will be discovered</html>";
		private final String TOOLTIP_EXTRACT_FIELD_NAME = "<html>Parameter Name will be used as Extract Field Name.</html>";
		private final String TOOLTIP_STATIC_VALUE = "<html>The defined value will be used</html>";
		private final String TOOLTIP_FROM_TO_STRING = "<html>The value between the \"From\" and \"To\" String will be extracted.<br>The desired value can be marked in message editor and directly<br>set as From-To String by the context menu.</html>";
		private final String TOOLTIP_PROMPT_FOR_INPUT = "<html>Value can be entered manually if request has a Parameter with corresponding name</html>";
		private final PlaceholderTextArea nameTextField;
		private final JButton removeButton;
		private final JComboBox<String> tokenValueComboBox;
		private final PlaceholderTextArea genericTextField;
		private String placeholderCache = "";
		private EnumSet<TokenLocation> tokenLocationSet = EnumSet.allOf(TokenLocation.class);
		private EnumSet<AutoExtractLocation> autoExtractLocationSet = AutoExtractLocation.defaultSet();
		private EnumSet<FromToExtractLocation> fromToExtractLocationSet = FromToExtractLocation.defaultSet();
		private final ArrayList<JLabel> headerJLabelList = new ArrayList<>();
		private boolean caseSensitiveTokenName = true;
		private boolean addTokenIfNotExists = false;
		private boolean removeToken = false;
		private boolean urlEncoded = true;
		private boolean urlDecoded = false;
		String aliases = "";

		TokenPanel() {
			setLayout(new GridBagLayout());
			GridBagConstraints c = new GridBagConstraints();
			c.gridx = 0;
			c.gridy = 0;
			c.fill = GridBagConstraints.NONE;
			c.gridwidth = 1;
			c.insets = new Insets(10, 5, 0, 5);

			addHeader("Parameter Name", c);
			nameTextField = new PlaceholderTextArea(1, 20);
			nameTextField.setToolTipText(TOOLTIP_EXTRACT_TOKEN_NAME);
			nameTextField.putClientProperty("html.disable", null);
			nameTextField.setPlaceholder("Enter Parameter Name (Wildcard *)...");
			add(nameTextField, c);

			c.gridx++;
			addHeader("Parameter Value", c);
			String[] tokenValueItems = { OPTION_AUTO_EXTRACT, OPTION_STATIC_VALUE, OPTION_FROM_TO_STRING,
					OPTION_PROMPT_FOR_INPUT };
			tokenValueComboBox = new JComboBox<>(tokenValueItems);
			tokenValueComboBox.setToolTipText(TOOLTIP_VALUE_EXTRACTION);
			tokenValueComboBox.putClientProperty("html.disable", null);
			add(tokenValueComboBox, c);

			c.gridx++;
			addHeader("Static Value / From To String", c);
			genericTextField = new PlaceholderTextArea(1, 27);
			genericTextField.setToolTipText(TOOLTIP_EXTRACT_FIELD_NAME);
			genericTextField.putClientProperty("html.disable", null);
			genericTextField.setPlaceholder("");
			genericTextField.setEnabled(false);
			add(genericTextField, c);

			c.gridx++;
			JButton settingsButton = new JButton("\u2699");
			settingsButton.setToolTipText("Parameter Settings");
			settingsButton.addActionListener(e -> new TokenSettingsDialog(this));
			add(settingsButton, c);

			c.gridx++;
			removeButton = new JButton("\u2715");
			removeButton.setToolTipText("Remove Parameter");
			add(removeButton, c);

			tokenValueComboBox.addActionListener(e -> valueComboBoxChanged(tokenValueComboBox.getSelectedItem().toString()));
		}

		private void addHeader(String name, GridBagConstraints c) {
			c.gridy = 0;
			JLabel label = new JLabel(name);
			add(label, c);
			headerJLabelList.add(label);
			c.gridy = 1;
		}

		void setHeaderVisible(boolean visible) {
			for (JLabel label : headerJLabelList) {
				label.setVisible(visible);
			}
		}

		private void valueComboBoxChanged(String newOption) {
			genericTextField.setEnabled(true);
			if (newOption.equals(OPTION_AUTO_EXTRACT)) {
				genericTextField.setEnabled(false);
				genericTextField.setPlaceholder("");
				genericTextField.setToolTipText(TOOLTIP_EXTRACT_FIELD_NAME);
				genericTextField.putClientProperty("html.disable", null);
			}
			if (newOption.equals(OPTION_STATIC_VALUE)) {
				genericTextField.setPlaceholder(PLACEHOLDER_STATIC_VALUE);
				genericTextField.setToolTipText(TOOLTIP_STATIC_VALUE);
				genericTextField.putClientProperty("html.disable", null);
			}
			if (newOption.equals(OPTION_FROM_TO_STRING)) {
				genericTextField.setPlaceholder(PLACEHOLDER_FROM_TO_STRING);
				genericTextField.setToolTipText(TOOLTIP_FROM_TO_STRING);
				genericTextField.putClientProperty("html.disable", null);
				if (genericTextField.getText().equals("")) {
					genericTextField.setText("from [] to []");
				}
			}
			if (newOption.equals(OPTION_PROMPT_FOR_INPUT)) {
				genericTextField.setEnabled(false);
				genericTextField.setPlaceholder("");
				genericTextField.setToolTipText(TOOLTIP_PROMPT_FOR_INPUT);
				genericTextField.putClientProperty("html.disable", null);
			}
			genericTextField.repaint();
		}

		void setFieldsEnabledDisabled() {
			if (removeToken) {
				tokenValueComboBox.setEnabled(false);
				genericTextField.setEnabled(false);
				placeholderCache = genericTextField.getPlaceholder();
				genericTextField.setPlaceholder("");
			} else {
				tokenValueComboBox.setEnabled(true);
				genericTextField.setEnabled(true);
				genericTextField.setPlaceholder(placeholderCache);
			}
		}

		JButton getRemoveButton() {
			return removeButton;
		}

		String getTokenName() {
			return nameTextField.getText();
		}

		void setTokenName(String name) {
			nameTextField.setText(name);
		}

		boolean isRemoveToken() {
			return removeToken;
		}

		void setIsRemoveToken(boolean isRemoveToken) {
			removeToken = isRemoveToken;
			setFieldsEnabledDisabled();
		}

		void setTokenValueComboBox(boolean isAuto, boolean isStatic, boolean isFromToString, boolean isPromptForInput) {
			if (isAuto) {
				tokenValueComboBox.setSelectedItem(OPTION_AUTO_EXTRACT);
			}
			if (isStatic) {
				tokenValueComboBox.setSelectedItem(OPTION_STATIC_VALUE);
			}
			if (isFromToString) {
				tokenValueComboBox.setSelectedItem(OPTION_FROM_TO_STRING);
			}
			if (isPromptForInput) {
				tokenValueComboBox.setSelectedItem(OPTION_PROMPT_FOR_INPUT);
			}
		}

		void setGenericTextFieldText(String text) {
			genericTextField.setText(text);
		}

		boolean isAutoExtract() {
			if (isRemoveToken()) {
				return false;
			} else {
				return tokenValueComboBox.getSelectedItem().equals(OPTION_AUTO_EXTRACT);
			}
		}

		boolean isStaticValue() {
			if (isRemoveToken()) {
				return false;
			} else {
				return tokenValueComboBox.getSelectedItem().equals(OPTION_STATIC_VALUE);
			}
		}

		boolean isFromToString() {
			if (isRemoveToken()) {
				return false;
			} else {
				return tokenValueComboBox.getSelectedItem().equals(OPTION_FROM_TO_STRING);
			}
		}

		boolean isPromptForInput() {
			if (isRemoveToken()) {
				return false;
			} else {
				return tokenValueComboBox.getSelectedItem().equals(OPTION_PROMPT_FOR_INPUT);
			}
		}

		void setPromptForInput() {
			if (!isRemoveToken()) {
				tokenValueComboBox.setSelectedItem(OPTION_PROMPT_FOR_INPUT);
			}
		}

		String getAutoExtractFieldName() {
			if (isAutoExtract()) {
				return nameTextField.getText();
			} else {
				return null;
			}
		}

		String getStaticTokenValue() {
			if (isStaticValue()) {
				return genericTextField.getText();
			} else {
				return null;
			}
		}

		String getGrepFromString() {
			if (isFromToString()) {
				return getFromToArray(genericTextField.getText())[0];
			} else {
				return null;
			}
		}

		String getGrepToString() {
			if (isFromToString()) {
				return getFromToArray(genericTextField.getText())[1];
			} else {
				return null;
			}
		}

		String[] getFromToStringArray() {
			if (isFromToString()) {
				return getFromToArray(genericTextField.getText());
			} else {
				return null;
			}
		}

		boolean isSelectedItem(String item) {
			return tokenValueComboBox.getSelectedItem().equals(item);
		}

		void setAutoExtractFieldName(String extractFieldName) {
			tokenValueComboBox.setSelectedItem(OPTION_AUTO_EXTRACT);
			valueComboBoxChanged(OPTION_AUTO_EXTRACT);
		}

		void setStaticTokenValue(String tokenValue) {
			tokenValueComboBox.setSelectedItem(OPTION_STATIC_VALUE);
			valueComboBoxChanged(OPTION_STATIC_VALUE);
			genericTextField.setText(tokenValue);
		}

		void setFromToString(String fromString, String toString) {
			tokenValueComboBox.setSelectedItem(OPTION_FROM_TO_STRING);
			valueComboBoxChanged(OPTION_STATIC_VALUE);
			genericTextField.setText("from [" + fromString + "] to [" + toString + "]");
		}

		void setRedColorNameTextField() {
			nameTextField.setBackground(GenericHelper.getErrorBgColor());
		}

		void setRedColorGenericTextField() {
			genericTextField.setBackground(GenericHelper.getErrorBgColor());
		}

		void setDefaultColorAllTextFields() {
			Color color = UIManager.getColor("TextField.background");
			nameTextField.setBackground(color);
			genericTextField.setBackground(color);
		}

		private String[] getFromToArray(String text) {
			if (!isFromToString()) {
				return null;
			}
			String fromString = null;
			String toString = null;
			String[] split1From = text.trim().split("from \\[");
			if (split1From.length == 2) {
				String[] split2From = split1From[1].split("\\] to \\[");
				if (split2From.length == 2) {
					fromString = split2From[0];
				}
			}
			String[] split1To = text.trim().split("\\] to \\[");
			if (split1To.length == 2) {
				if (split1To[1].endsWith("]")) {
					toString = split1To[1].substring(0, split1To[1].length() - 1);
				}
			}
			if (fromString != null && toString != null && !fromString.equals("")) {
				String[] fromToArry = { fromString, toString };
				if (fromString.contains("\n") || toString.contains("\n")) {
					return null;
				}
				return fromToArry;
			} else {
				return null;
			}
		}

		EnumSet<TokenLocation> getTokenLocationSet() {
			return tokenLocationSet;
		}

		void setTokenLocationSet(EnumSet<TokenLocation> tokenLocationSet) {
			this.tokenLocationSet = tokenLocationSet;
		}

		EnumSet<AutoExtractLocation> getAutoExtractLocationSet() {
			return autoExtractLocationSet;
		}

		void setAutoExtractLocationSet(EnumSet<AutoExtractLocation> autoExtractLocationSet) {
			this.autoExtractLocationSet = autoExtractLocationSet;
		}

		EnumSet<FromToExtractLocation> getFromToExtractLocationSet() {
			return fromToExtractLocationSet;
		}

		void setFromToExtractLocationSet(EnumSet<FromToExtractLocation> fromToExtractLocationSet) {
			this.fromToExtractLocationSet = fromToExtractLocationSet;
		}

		boolean isCaseSensitiveTokenName() {
			return caseSensitiveTokenName;
		}

		void setCaseSensitiveTokenName(boolean caseSensitiveTokenName) {
			this.caseSensitiveTokenName = caseSensitiveTokenName;
		}

		String getAliases() {
			return this.aliases;
		}

		void setAliases(String aliases) {
			this.aliases = aliases;
		}

		boolean isAddTokenIfNotExists() {
			return addTokenIfNotExists;
		}

		void setAddTokenIfNotExists(boolean addTokenIfNotExists) {
			this.addTokenIfNotExists = addTokenIfNotExists;
		}

		boolean isUrlEncoded() {
			return urlEncoded;
		}

		void setUrlEncoded(boolean urlEncoded) {
			this.urlEncoded = urlEncoded;
		}

		boolean isUrlDecoded() {
			return urlDecoded;
		}

		void setUrlDecoded(boolean urlDecoded) {
			this.urlDecoded = urlDecoded;
		}
	}

	static final class ConfigurationPanel extends JPanel {

		private static final long serialVersionUID = -4278008236240529083L;
		private final String ANALYZER_STOPPED_TEXT = "<html><span style='color:red; font-weight: bold'>&#x26AB;</span> Analyzer Stopped</html>";
		private final String ANALYZER_STARTED_TEXT = "<html><span style='color:green; font-weight: bold'>&#x26AB;</span> Analyzer Running</html>";
		private final String ANALYZER_PAUSED_TEXT = "<html><span style='color:orange; font-weight: bold'>&#x26AB;</span> Analyzer Paused</html>";
		private final String PAUSE_TEXT = "\u23f8";
		private final String PLAY_TEXT = "\u25b6";
		private final JButton startStopButton = new JButton();
		private final JButton pauseButton = new JButton();
		private final JPanel filterPanel;
		private final LinkedHashMap<String, SessionPanel> sessionPanelMap = new LinkedHashMap<>();
		private final SessionTabbedPane sessionTabbedPane = new SessionTabbedPane();
		boolean sessionListChanged = true;
		private final MainPanel mainPanel;

		ConfigurationPanel(MainPanel mainPanel) {
			this.mainPanel = mainPanel;
			sessionTabbedPane.addNewSessionListener(() -> {
				String sessionName = JOptionPane.showInputDialog(sessionTabbedPane, "Enter Name of Session");
				if (sessionName != null && isSessionNameValid(sessionName)) {
					createSession(sessionName);
				}
			});

			sessionTabbedPane.addCloneSessionListener(() -> {
				String newSessionName = JOptionPane.showInputDialog(sessionTabbedPane, "Enter Name of New Session");
				if (newSessionName != null && isSessionNameValid(newSessionName)) {
					int currentIndex = sessionTabbedPane.getSelectedIndex();
					String currentSessionName = sessionTabbedPane.getTitleAt(currentIndex);
					doCloneSession(newSessionName, sessionPanelMap.get(currentSessionName));
				}
			});

			sessionTabbedPane.addRenameSessionListener(currentName -> {
				String sessionName = JOptionPane.showInputDialog(sessionTabbedPane, "Rename Current Session:",
						currentName);
				if (sessionName != null && isSessionNameValid(sessionName)) {
					if (doModify()) {
						sessionTabbedPane.setTitleAt(getTabbedPaneIndexForTitle(currentName), sessionName);
						sessionPanelMap.put(sessionName, sessionPanelMap.get(currentName));
						sessionPanelMap.remove(currentName);
						sessionPanelMap.get(sessionName).setSessionName(sessionName);
					}
				}
			});

			sessionTabbedPane.addDeleteSessionListener(title -> {
				if (doModify()) {
					sessionPanelMap.remove(title);
					sessionTabbedPane.remove(getTabbedPaneIndexForTitle(title));
					sessionTabbedPane.setSelectedIndex(0);
				}
			});

			filterPanel = new JPanel();
			filterPanel.setLayout(new BoxLayout(filterPanel, BoxLayout.Y_AXIS));

			HintCheckBox onlyInScopeButton = new HintCheckBox("Only In Scope");
			onlyInScopeButton.setSelected(true);
			addFilter(new InScopeFilter(filterPanel.getComponentCount(), "Only In Scope requests are analyzed"),
					onlyInScopeButton, "");
			filterPanel.add(onlyInScopeButton);

			HintCheckBox onlyProxyButton = new HintCheckBox("Only Proxy Traffic");
			onlyProxyButton.setSelected(true);
			addFilter(new OnlyProxyFilter(filterPanel.getComponentCount(),
					"Analyze only proxy traffic. Unselect to analyze repeater and proxy traffic"), onlyProxyButton, "");
			filterPanel.add(onlyProxyButton);

			HintCheckBox fileTypeFilterButton = new HintCheckBox("Exclude Filetypes");
			fileTypeFilterButton.setSelected(true);
			addFilter(new FileTypeFilter(filterPanel.getComponentCount(), "Excludes every specified filetype"),
					fileTypeFilterButton, "Enter filetypes to filter. Comma separated.\r\neg: jpg, png, js");
			filterPanel.add(fileTypeFilterButton);

			HintCheckBox methodFilterButton = new HintCheckBox("Exclude HTTP Methods");
			methodFilterButton.setSelected(true);
			addFilter(new MethodFilter(filterPanel.getComponentCount(), "Excludes every specified http method"),
					methodFilterButton, "Enter HTTP methods to filter. Comma separated.\r\neg: OPTIONS, TRACE");
			filterPanel.add(methodFilterButton);

			HintCheckBox statusCodeFilterButton = new HintCheckBox("Exclude Status Codes");
			statusCodeFilterButton.setSelected(true);
			addFilter(new StatusCodeFilter(filterPanel.getComponentCount(), "Excludes every specified status code"),
					statusCodeFilterButton, "Enter status codes to filter. Comma separated.\r\neg: 204, 304");
			filterPanel.add(statusCodeFilterButton);

			HintCheckBox pathFilterButton = new HintCheckBox("Exclude Paths");
			pathFilterButton.setSelected(false);
			addFilter(new PathFilter(filterPanel.getComponentCount(),
					"Excludes every path that contains one of the specified string literals"), pathFilterButton,
					"Enter String literals for paths to be excluded. Comma separated.\r\neg: log, libraries");
			filterPanel.add(pathFilterButton);

			HintCheckBox queryFilterButton = new HintCheckBox("Exclude Queries / Params");
			queryFilterButton.setSelected(false);
			addFilter(new QueryFilter(filterPanel.getComponentCount(),
					"Excludes every GET query that contains one of the specified string literals"), queryFilterButton,
					"Enter string literals for queries to be excluded. Comma separated.\r\neg: log, core");
			filterPanel.add(queryFilterButton);

			startStopButton.putClientProperty("html.disable", null);
			startStopButton.setText(ANALYZER_STOPPED_TEXT);
			startStopButton.addActionListener(e -> {
				try {
					startStopButtonPressed();
				} catch (Exception ex) {
				}
			});

			pauseButton.setText(PAUSE_TEXT);
			pauseButton.setEnabled(false);
			pauseButton.addActionListener(e -> pauseButtonPressed());

			JButton settingsButton = new JButton("Settings");
			settingsButton.addActionListener(e -> new SettingsDialog(this));

			setLayout(new GridBagLayout());
			JPanel startStopButtonPanel = new JPanel();
			startStopButtonPanel.setLayout(new GridBagLayout());
			GridBagConstraints c1 = new GridBagConstraints();
			c1.fill = GridBagConstraints.BOTH;
			c1.gridx = 0;
			c1.insets = new Insets(10, 0, 0, 5);
			c1.gridy = 1;
			c1.gridwidth = 1;
			startStopButtonPanel.add(startStopButton, c1);
			c1.gridx = 1;
			startStopButtonPanel.add(pauseButton, c1);
			c1.gridy = 2;
			c1.gridx = 0;
			c1.gridwidth = 2;
			startStopButtonPanel.add(new JLabel(" "), c1);
			c1.gridy = 3;
			startStopButtonPanel.add(settingsButton, c1);

			GridBagConstraints c = new GridBagConstraints();
			c.gridx = 0;
			c.gridy = 0;
			c.anchor = GridBagConstraints.PAGE_START;
			c.insets = new Insets(10, 20, 20, 20);

			add(startStopButtonPanel, c);
			c.gridx = 1;
			c.insets = new Insets(5, 20, 20, 20);
			sessionTabbedPane.setBorder(
					new CompoundBorder(BorderFactory.createTitledBorder("Sessions"), new EmptyBorder(3, 3, 3, 3)));
			add(sessionTabbedPane, c);
			c.insets = new Insets(5, 20, 20, 25);
			c.gridx = 2;
			filterPanel.setBorder(
					new CompoundBorder(BorderFactory.createTitledBorder("Filters"), new EmptyBorder(3, 3, 3, 3)));
			add(filterPanel, c);
		}

		void loadAutoStoredData() {
			try {
				String storedData = DataStorageProvider.loadSetup();
				if (storedData != null) {
					loadSetup(storedData);
					mainPanel.updateDividerLocation();
				}
			} catch (Exception e) {
			}
			if (sessionTabbedPane.getTabCount() == 1) {
				createSession("user1");
			}
			sessionTabbedPane.setSelectedIndex(0);
		}

		SessionTabbedPane sessionTabbedPaneOf() {
			return sessionTabbedPane;
		}

		void saveSetup() {
			JFileChooser chooser = new JFileChooser();
			chooser.setSelectedFile(new File("Auth_Analyzer_Setup.json"));
			int status = chooser.showSaveDialog(this);
			if (status == JFileChooser.APPROVE_OPTION) {
				File file = chooser.getSelectedFile();
				if (!file.getName().endsWith(".json")) {
					String newFileName;
					if (file.getName().lastIndexOf(".") != -1) {
						int index = file.getAbsolutePath().lastIndexOf(".");
						newFileName = file.getAbsolutePath().substring(0, index);
					} else {
						newFileName = file.getAbsolutePath();
					}
					newFileName = newFileName + ".json";
					file = new File(newFileName);
				}
				try {
					FileWriter writer = new FileWriter(file);
					createSessionObjects(false);
					writer.write(DataStorageProvider.getSetupAsJsonString());
					writer.close();
					JOptionPane.showMessageDialog(this, "Successfully saved to\n" + file.getAbsolutePath());
				} catch (Exception e) {
					JOptionPane.showMessageDialog(this, "Error.\nCan not write setup to JSON file.");
				}
			}
		}

		void loadSetup() {
			if (doModify()) {
				JFileChooser chooser = new JFileChooser();
				int status = chooser.showOpenDialog(this);
				if (status == JFileChooser.APPROVE_OPTION) {
					File selectedFile = chooser.getSelectedFile();
					if (selectedFile != null) {
						try {
							Scanner scanner = new Scanner(selectedFile);
							String jsonString = "";
							while (scanner.hasNextLine()) {
								jsonString += scanner.nextLine();
							}
							scanner.close();
							sessionTabbedPane.removeAll();
							loadSetup(jsonString);
							mainPanel.updateDividerLocation();
							JOptionPane.showMessageDialog(this, "Setup successfully loaded");
						} catch (Exception e) {
							JOptionPane.showMessageDialog(this, "Error.\nCan not load setup from JSON file.");
						}
					}
				}
			}
		}

		private boolean isSessionNameValid(String sessionName) {
			if (sessionName != null && !sessionName.equals("") && !sessionPanelMap.containsKey(sessionName)
					&& !sessionName.equals("Original")) {
				return true;
			} else {
				JOptionPane.showMessageDialog(this, "The entered Session Name is invalid", "Session Name Invalid",
						JOptionPane.WARNING_MESSAGE);
				return false;
			}
		}

		SessionPanel createSession(String sessionName) {
			if (doModify()) {
				SessionPanel sessionPanel = new SessionPanel(sessionName, mainPanel);
				sessionTabbedPane.addTab(sessionName, sessionPanel);
				sessionTabbedPane.setSelectedIndex(sessionTabbedPane.getTabCount() - 2);
				sessionPanelMap.put(sessionName, sessionPanel);
				return sessionPanel;
			} else {
				return null;
			}
		}

		private boolean doCloneSession(String newSessionName, SessionPanel sessionPanelToClone) {
			if (doModify()) {
				SessionPanel sessionPanel = new SessionPanel(newSessionName, mainPanel);
				sessionPanel.setHeadersToReplaceText(sessionPanelToClone.getHeadersToReplaceText());
				sessionPanel.setHeadersToRemoveText(sessionPanelToClone.getHeadersToRemoveText());
				sessionPanel.setRemoveHeaders(sessionPanelToClone.isRemoveHeaders());
				sessionPanel.setFilterRequestsWithSameHeader(sessionPanelToClone.isFilterRequestsWithSameHeader());
				sessionPanel.setRestrictToScope(sessionPanelToClone.isRestrictToScope());
				sessionPanel.setRestrictToScopeText(sessionPanelToClone.getRestrictToScopeText());
				sessionPanel.setTestCors(sessionPanelToClone.isTestCors());
				sessionPanel.setMatchAndReplaceList(sessionPanelToClone.getMatchAndReplaceList());
				for (TokenPanel tokenPanel : sessionPanelToClone.getTokenPanelList()) {
					TokenPanel newTokenPanel = sessionPanel.addToken(tokenPanel.getTokenName());
					newTokenPanel.setTokenLocationSet(tokenPanel.getTokenLocationSet());
					newTokenPanel.setAutoExtractLocationSet(tokenPanel.getAutoExtractLocationSet());
					newTokenPanel.setFromToExtractLocationSet(tokenPanel.getFromToExtractLocationSet());
					newTokenPanel.setIsRemoveToken(tokenPanel.isRemoveToken());
					newTokenPanel.setAddTokenIfNotExists(tokenPanel.isAddTokenIfNotExists());
					newTokenPanel.setCaseSensitiveTokenName(tokenPanel.isCaseSensitiveTokenName());
					if (tokenPanel.isAutoExtract()) {
						newTokenPanel.setAutoExtractFieldName(tokenPanel.getAutoExtractFieldName());
					}
					if (tokenPanel.isStaticValue()) {
						newTokenPanel.setStaticTokenValue(tokenPanel.getStaticTokenValue());
					}
					if (tokenPanel.isFromToString()) {
						newTokenPanel.setFromToString(tokenPanel.getGrepFromString(), tokenPanel.getGrepToString());
					}
					if (tokenPanel.isPromptForInput()) {
						newTokenPanel.setPromptForInput();
					}
				}
				sessionTabbedPane.addTab(newSessionName, sessionPanel);
				sessionTabbedPane.setSelectedIndex(sessionTabbedPane.getTabCount() - 2);
				sessionPanelMap.put(newSessionName, sessionPanel);
				return true;
			} else {
				return false;
			}
		}

		SessionPanel createSession(String sessionName, String headerToReplace) {
			if (!sessionPanelMap.containsKey(sessionName)) {
				SessionPanel sessionPanel = createSession(sessionName);
				if (sessionPanel != null) {
					sessionPanel.setHeadersToReplaceText(headerToReplace);
					return sessionPanel;
				}
			}
			return null;
		}

		private boolean doModify() {
			if (CONFIG.getTableModel() != null && CONFIG.getTableModel().getRowCount() > 0 && !sessionListChanged) {
				int selection = JOptionPane.showConfirmDialog(this,
						"You are going to modify your session setup." + "\nTable data will be lost.",
						"Change Session Setup", JOptionPane.OK_CANCEL_OPTION);
				if (selection == JOptionPane.YES_OPTION) {
					sessionListChanged = true;
					mainPanel.getCenterPanel().clearTable();
					return true;
				} else {
					return false;
				}
			} else {
				sessionListChanged = true;
				return true;
			}
		}

		SessionPanel getSessionPanelByName(String name) {
			return sessionPanelMap.get(name);
		}

		void setSelectedSession(String sessionName) {
			int index = getTabbedPaneIndexForTitle(sessionName);
			if (index != -1) {
				sessionTabbedPane.setSelectedIndex(index);
			}
		}

		private int getTabbedPaneIndexForTitle(String title) {
			for (int i = 0; i < sessionTabbedPane.getTabCount() - 1; i++) {
				if (sessionTabbedPane.getTitleAt(i).equals(title)) {
					return i;
				}
			}
			return -1;
		}

		ArrayList<String> getSessionNames() {
			ArrayList<String> sessionNames = new ArrayList<>();
			for (int i = 0; i < sessionTabbedPane.getTabCount() - 1; i++) {
				sessionNames.add(sessionTabbedPane.getTitleAt(i));
			}
			return sessionNames;
		}

		private void addFilter(RequestFilter filter, HintCheckBox onOffButton, String inputDialogText) {
			CONFIG.addRequestFilter(filter);
			filter.registerOnOffButton(onOffButton);
			onOffButton.addActionListener(new java.awt.event.ActionListener() {
				@Override
				public void actionPerformed(java.awt.event.ActionEvent e) {
					if (onOffButton.isSelected() && filter.hasStringLiterals()) {
						String[] inputArray = getInputArray(onOffButton, inputDialogText,
								GenericHelper.getArrayAsString(filter.getFilterStringLiterals()));
						if (inputArray != null) {
							filter.setFilterStringLiterals(inputArray);
						}
					}
				}
			});
		}

		void startStopButtonPressed() {
			if (sessionPanelMap.size() == 0) {
				JOptionPane.showMessageDialog(this, "No Session Created");
			} else {
				if (CONFIG.isRunning() || pauseButton.getText().equals(PLAY_TEXT)) {
					for (String session : sessionPanelMap.keySet()) {
						sessionPanelMap.get(session).setStopped();
					}
					sessionTabbedPane.setModifEnabled(true);
					pauseButton.setText(PAUSE_TEXT);
					pauseButton.setEnabled(false);
					CONFIG.setRunning(false);
					startStopButton.setText(ANALYZER_STOPPED_TEXT);
				} else {
					boolean success = true;
					for (String session : sessionPanelMap.keySet()) {
						SessionPanel sessionPanel = sessionPanelMap.get(session);
						if (!sessionPanel.tokensValid() || !sessionPanel.isHeaderValid()
								|| !sessionPanel.isScopeValid()) {
							success = false;
							setSelectedSession(session);
							break;
						}
					}
					if (success) {
						createSessionObjects(true);
						try {
							DataStorageProvider.saveSetup();
						} catch (Exception e) {
						}
						for (RequestFilter filter : CONFIG.getRequestFilterList()) {
							filter.resetFilteredAmount();
						}
						if (sessionListChanged) {
							mainPanel.getCenterPanel().initCenterPanel();
						}
						sessionTabbedPane.setModifEnabled(false);
						pauseButton.setEnabled(true);
						CONFIG.setRunning(true);
						startStopButton.setText(ANALYZER_STARTED_TEXT);
						sessionListChanged = false;
					}
				}
				mainPanel.updateDividerLocation();
			}
		}

		void createSessionObjects(boolean setRunning) {
			if (sessionPanelMap.size() != CONFIG.getSessions().size()) {
				sessionListChanged = true;
			}
			for (String session : sessionPanelMap.keySet()) {
				if (CONFIG.getSessionByName(session) == null) {
					sessionListChanged = true;
					break;
				}
			}
			if (sessionListChanged) {
				CONFIG.clearSessionList();
			}
			for (String session : sessionPanelMap.keySet()) {
				SessionPanel sessionPanel = sessionPanelMap.get(session);
				ArrayList<Token> tokenList = new ArrayList<>();
				for (TokenPanel tokenPanel : sessionPanel.getTokenPanelList()) {
					Token token = new TokenBuilder().setName(tokenPanel.getTokenName())
							.setTokenLocationSet(tokenPanel.getTokenLocationSet())
							.setAutoExtractLocationSet(tokenPanel.getAutoExtractLocationSet())
							.setFromToExtractLocationSet(tokenPanel.getFromToExtractLocationSet())
							.setValue(tokenPanel.getStaticTokenValue())
							.setExtractName(tokenPanel.getAutoExtractFieldName())
							.setGrepFromString(tokenPanel.getGrepFromString())
							.setGrepToString(tokenPanel.getGrepToString()).setIsRemove(tokenPanel.isRemoveToken())
							.setIsAutoExtract(tokenPanel.isAutoExtract())
							.setIsStaticValue(tokenPanel.isStaticValue())
							.setIsFromToString(tokenPanel.isFromToString())
							.setIsPromptForInput(tokenPanel.isPromptForInput())
							.setIsCaseSensitiveTokenName(tokenPanel.isCaseSensitiveTokenName())
							.setIsAddIfNotExists(tokenPanel.isAddTokenIfNotExists())
							.setIsUrlEncoded(tokenPanel.isUrlEncoded()).setAliases(tokenPanel.getAliases()).build();
					tokenList.add(token);
				}
				Session newSession = null;
				if (sessionListChanged) {
					newSession = new Session(session, sessionPanel.getHeadersToReplaceText(),
							sessionPanel.isRemoveHeaders(), sessionPanel.getHeadersToRemoveText(),
							sessionPanel.isFilterRequestsWithSameHeader(), sessionPanel.isRestrictToScope(),
							sessionPanel.getScopeUrl(), sessionPanel.isTestCors(), tokenList,
							sessionPanel.getMatchAndReplaceList());
					CONFIG.addSession(newSession);
				} else {
					newSession = CONFIG.getSessionByName(session);
					newSession.setHeadersToReplace(sessionPanel.getHeadersToReplaceText());
					newSession.setRemoveHeaders(sessionPanel.isRemoveHeaders());
					newSession.setHeadersToRemove(sessionPanel.getHeadersToRemoveText());
					newSession.setFilterRequestsWithSameHeader(sessionPanel.isFilterRequestsWithSameHeader());
					newSession.setRestrictToScope(sessionPanel.isRestrictToScope());
					newSession.setScopeUrl(sessionPanel.getScopeUrl());
					newSession.setTestCors(sessionPanel.isTestCors());
					newSession.setMatchAndReplaceList(sessionPanel.getMatchAndReplaceList());
					for (Token newToken : tokenList) {
						for (Token oldToken : newSession.getTokens()) {
							if (newToken.getName().equals(oldToken.getName())) {
								if (newToken.isAutoExtract() && oldToken.isAutoExtract()
										|| newToken.isFromToString() && oldToken.isFromToString()) {
									newToken.setValue(oldToken.getValue());
									newToken.setRequestResponse(oldToken.getRequestResponse());
								}
							}
						}
					}
					newSession.setTokens(tokenList);
				}
				if (setRunning) {
					sessionPanel.setRunning();
					sessionPanel.getStatusPanel().init(newSession);
				}
			}
		}

		private void loadSetup(String jsonString) {
			sessionPanelMap.clear();
			sessionTabbedPane.removeAll();
			Json setup = Json.parse(jsonString);
			Json sessionsArray = setup.members.get("sessions");
			if (sessionsArray != null) {
				for (Json sessionEl : sessionsArray.items) {
					String sessionName = sessionEl.members.get("name").asString();
					SessionPanel sessionPanel = new SessionPanel(sessionName, mainPanel);
					sessionPanel.setHeadersToReplaceText(str(sessionEl, "headersToReplace"));
					sessionPanel.setFilterRequestsWithSameHeader(bool(sessionEl, "filterRequestsWithSameHeader"));
					if (sessionEl.members.get("removeHeaders") != null) {
						sessionPanel.setRemoveHeaders(bool(sessionEl, "removeHeaders"));
					}
					if (sessionEl.members.get("headersToRemove") != null) {
						sessionPanel.setHeadersToRemoveText(str(sessionEl, "headersToRemove"));
					}
					if (sessionEl.members.get("restrictToScope") != null) {
						sessionPanel.setRestrictToScope(bool(sessionEl, "restrictToScope"));
					}
					if (sessionEl.members.get("scopeUrl") != null && sessionEl.members.get("scopeUrl").kind != Json.NUL) {
						sessionPanel.setRestrictToScopeText(str(sessionEl, "scopeUrl"));
					}
					if (sessionEl.members.get("testCors") != null) {
						sessionPanel.setTestCors(bool(sessionEl, "testCors"));
					}
					if (sessionEl.members.get("matchAndReplaceList") != null) {
						ArrayList<MatchAndReplace> matchAndReplaceList = new ArrayList<>();
						for (Json mrEl : sessionEl.members.get("matchAndReplaceList").items) {
							if (mrEl.members.get("match") != null && mrEl.members.get("replace") != null) {
								matchAndReplaceList.add(new MatchAndReplace(mrEl.members.get("match").asString(),
										mrEl.members.get("replace").asString()));
							}
						}
						sessionPanel.setMatchAndReplaceList(matchAndReplaceList);
					}
					Json tokenArray = sessionEl.members.get("tokens");
					if (tokenArray != null) {
						for (Json tokenElement : tokenArray.items) {
							TokenPanel tokenPanel = sessionPanel.addToken(str(tokenElement, "name"));
							if (tokenElement.members.get("tokenLocationSet") != null) {
								EnumSet<TokenLocation> tokenLocationSet = EnumSet.noneOf(TokenLocation.class);
								for (Json loc : tokenElement.members.get("tokenLocationSet").items) {
									try {
										tokenLocationSet.add(TokenLocation.valueOf(loc.asString()));
									} catch (Exception e) {
									}
								}
								tokenPanel.setTokenLocationSet(tokenLocationSet);
							}
							if (tokenElement.members.get("autoExtractLocationSet") != null) {
								EnumSet<AutoExtractLocation> set = EnumSet.noneOf(AutoExtractLocation.class);
								for (Json loc : tokenElement.members.get("autoExtractLocationSet").items) {
									try {
										set.add(AutoExtractLocation.valueOf(loc.asString()));
									} catch (Exception e) {
									}
								}
								tokenPanel.setAutoExtractLocationSet(set);
							}
							if (tokenElement.members.get("fromToExtractLocationSet") != null) {
								EnumSet<FromToExtractLocation> set = EnumSet.noneOf(FromToExtractLocation.class);
								for (Json loc : tokenElement.members.get("fromToExtractLocationSet").items) {
									try {
										set.add(FromToExtractLocation.valueOf(loc.asString()));
									} catch (Exception e) {
									}
								}
								tokenPanel.setFromToExtractLocationSet(set);
							}
							if (tokenElement.members.get("addIfNotExists") != null) {
								tokenPanel.setAddTokenIfNotExists(bool(tokenElement, "addIfNotExists"));
							}
							if (tokenElement.members.get("urlEncoded") != null) {
								tokenPanel.setUrlEncoded(bool(tokenElement, "urlEncoded"));
							}
							if (tokenElement.members.get("urlDecoded") != null) {
								tokenPanel.setUrlDecoded(bool(tokenElement, "urlDecoded"));
							}
							if (tokenElement.members.get("caseSensitiveTokenName") != null) {
								tokenPanel.setCaseSensitiveTokenName(bool(tokenElement, "caseSensitiveTokenName"));
							}
							if (tokenElement.members.get("aliases") != null) {
								tokenPanel.setAliases(str(tokenElement, "aliases"));
							}
							tokenPanel.setIsRemoveToken(bool(tokenElement, "remove"));
							tokenPanel.setTokenValueComboBox(bool(tokenElement, "autoExtract"),
									bool(tokenElement, "staticValue"), bool(tokenElement, "fromToString"),
									bool(tokenElement, "promptForInput"));
							if (tokenElement.members.get("extractName") != null
									&& tokenElement.members.get("extractName").kind != Json.NUL) {
								tokenPanel.setGenericTextFieldText(str(tokenElement, "extractName"));
							} else if (tokenElement.members.get("grepFromString") != null
									&& tokenElement.members.get("grepToString") != null) {
								tokenPanel.setGenericTextFieldText("from [" + str(tokenElement, "grepFromString")
										+ "] to [" + str(tokenElement, "grepToString") + "]");
							} else if (tokenElement.members.get("value") != null
									&& tokenElement.members.get("value").kind != Json.NUL) {
								tokenPanel.setGenericTextFieldText(str(tokenElement, "value"));
							}
						}
					}
					sessionTabbedPane.addTab(sessionPanel.getSessionName(), sessionPanel);
					sessionPanelMap.put(sessionPanel.getSessionName(), sessionPanel);
					sessionTabbedPane.setModifEnabled(true);
				}
			}

			Json storedFiltersArray = setup.members.get("filters");
			if (storedFiltersArray != null) {
				for (Json filterEl : storedFiltersArray.items) {
					RequestFilter requestFilter = CONFIG.getRequestFilterAt((int) num(filterEl, "filterIndex"));
					requestFilter.setIsSelected(bool(filterEl, "isSelected"));
					if (filterEl.members.get("stringLiterals") != null) {
						Json tokenArray = filterEl.members.get("stringLiterals");
						String[] stringLiterals = new String[tokenArray.items.size()];
						for (int i = 0; i < tokenArray.items.size(); i++) {
							stringLiterals[i] = tokenArray.items.get(i).asString();
						}
						requestFilter.setFilterStringLiterals(stringLiterals);
					}
				}
			}
		}

		static String str(Json obj, String key) {
			Json v = obj.members.get(key);
			return v == null ? "" : v.rawSpan();
		}

		static boolean bool(Json obj, String key) {
			Json v = obj.members.get(key);
			return v != null && v.kind == Json.TRUE;
		}

		static double num(Json obj, String key) {
			Json v = obj.members.get(key);
			if (v == null || v.kind != Json.NUM) {
				return 0;
			}
			try {
				return Double.parseDouble(v.rawNumber);
			} catch (Exception e) {
				return 0;
			}
		}

		void pauseButtonPressed() {
			if (CONFIG.isRunning()) {
				CONFIG.setRunning(false);
				pauseButton.setText(PLAY_TEXT);
				startStopButton.setText(ANALYZER_PAUSED_TEXT);
				pauseButton.setToolTipText("Currently Paused");
			} else {
				CONFIG.setRunning(true);
				pauseButton.setText(PAUSE_TEXT);
				startStopButton.setText(ANALYZER_STARTED_TEXT);
				pauseButton.setToolTipText("Currently Running");
			}
		}

		boolean isPaused() {
			return pauseButton.getText().equals(PLAY_TEXT);
		}

		private String[] getInputArray(Component parentFrame, String message, String value) {
			String userInput = JOptionPane.showInputDialog(parentFrame, message, value);
			if (userInput == null) {
				return null;
			}
			String[] userInputParts = userInput.split(",");
			String[] inputs = new String[userInputParts.length];
			for (int i = 0; i < inputs.length; i++) {
				inputs[i] = userInputParts[i].trim();
			}
			return inputs;
		}
	}

	static final class RequestTableModel extends AbstractTableModel {

		private static final long serialVersionUID = 1L;
		private final ArrayList<OriginalRequestResponse> originalRequestResponseList = new ArrayList<>();
		private final int STATIC_COLUMN_COUNT = 7;

		ArrayList<OriginalRequestResponse> getOriginalRequestResponseList() {
			return originalRequestResponseList;
		}

		synchronized void addNewRequestResponse(OriginalRequestResponse requestResponse) {
			originalRequestResponseList.add(requestResponse);
			final int index = originalRequestResponseList.size() - 1;
			SwingUtilities.invokeLater(() -> fireTableRowsInserted(index, index));
		}

		boolean isDuplicate(int id, String endpoint) {
			for (OriginalRequestResponse requestResponse : originalRequestResponseList) {
				if (requestResponse.getEndpoint().equals(endpoint) && requestResponse.getId() < id) {
					return true;
				}
			}
			return false;
		}

		void deleteRequestResponse(OriginalRequestResponse requestResponse) {
			originalRequestResponseList.remove(requestResponse);
			SwingUtilities.invokeLater(() -> fireTableDataChanged());
		}

		void clearRequestMap() {
			originalRequestResponseList.clear();
			fireTableDataChanged();
		}

		OriginalRequestResponse getOriginalRequestResponse(int listIndex) {
			if (listIndex < originalRequestResponseList.size()) {
				return originalRequestResponseList.get(listIndex);
			} else {
				return null;
			}
		}

		OriginalRequestResponse getOriginalRequestResponseById(int id) {
			for (OriginalRequestResponse requestResponse : originalRequestResponseList) {
				if (requestResponse.getId() == id) {
					return requestResponse;
				}
			}
			return null;
		}

		@Override
		public int getColumnCount() {
			return STATIC_COLUMN_COUNT + (CONFIG.getSessions().size() * 4);
		}

		@Override
		public int getRowCount() {
			return originalRequestResponseList.size();
		}

		@Override
		public Object getValueAt(int row, int column) {
			if (row >= originalRequestResponseList.size()) {
				return null;
			}
			OriginalRequestResponse originalRequestResponse = originalRequestResponseList.get(row);
			int tempColumnIndex = 4;
			if (column == 0) {
				return originalRequestResponse.getId();
			}
			if (column == 1) {
				return originalRequestResponse.getMethod();
			}
			if (column == 2) {
				return originalRequestResponse.getHost();
			}
			if (column == 3) {
				return originalRequestResponse.getUrl();
			}
			if (column == 4) {
				return originalRequestResponse.getStatusCode();
			}
			for (int i = 0; i < CONFIG.getSessions().size(); i++) {
				tempColumnIndex++;
				if (column == tempColumnIndex) {
					return CONFIG.getSessions().get(i).getRequestResponseMap().get(originalRequestResponse.getId())
							.getStatusCode();
				}
			}
			tempColumnIndex++;
			if (column == tempColumnIndex) {
				return originalRequestResponse.getResponseContentLength();
			}
			for (int i = 0; i < CONFIG.getSessions().size(); i++) {
				tempColumnIndex++;
				if (column == tempColumnIndex) {
					return CONFIG.getSessions().get(i).getRequestResponseMap().get(originalRequestResponse.getId())
							.getResponseContentLength();
				}
			}
			for (int i = 0; i < CONFIG.getSessions().size(); i++) {
				tempColumnIndex++;
				if (column == tempColumnIndex) {
					int lengthDiff = originalRequestResponse.getResponseContentLength()
							- CONFIG.getSessions().get(i).getRequestResponseMap()
									.get(originalRequestResponse.getId()).getResponseContentLength();
					return lengthDiff;
				}
			}
			for (int i = 0; i < CONFIG.getSessions().size(); i++) {
				tempColumnIndex++;
				if (column == tempColumnIndex) {
					return CONFIG.getSessions().get(i).getRequestResponseMap().get(originalRequestResponse.getId())
							.getStatus();
				}
			}
			tempColumnIndex++;
			if (column == tempColumnIndex) {
				return originalRequestResponse.getComment();
			}
			throw new IndexOutOfBoundsException("Column index out of bounds: " + column);
		}

		@Override
		public String getColumnName(int column) {
			int tempColumnIndex = 4;
			if (column == 0) {
				return Column.ID.toString();
			}
			if (column == 1) {
				return Column.Method.toString();
			}
			if (column == 2) {
				return Column.Host.toString();
			}
			if (column == 3) {
				return Column.Path.toString();
			}
			if (column == 4) {
				return Column.Code.toString();
			}
			for (int i = 0; i < CONFIG.getSessions().size(); i++) {
				tempColumnIndex++;
				if (column == tempColumnIndex) {
					return CONFIG.getSessions().get(i).getName() + " " + Column.Code;
				}
			}
			tempColumnIndex++;
			if (column == tempColumnIndex) {
				return Column.Length.toString();
			}
			for (int i = 0; i < CONFIG.getSessions().size(); i++) {
				tempColumnIndex++;
				if (column == tempColumnIndex) {
					return CONFIG.getSessions().get(i).getName() + " " + Column.Length;
				}
			}
			for (int i = 0; i < CONFIG.getSessions().size(); i++) {
				tempColumnIndex++;
				if (column == tempColumnIndex) {
					return CONFIG.getSessions().get(i).getName() + " " + Column.Diff;
				}
			}
			for (int i = 0; i < CONFIG.getSessions().size(); i++) {
				tempColumnIndex++;
				if (column == tempColumnIndex) {
					return CONFIG.getSessions().get(i).getName() + " " + Column.Status;
				}
			}
			tempColumnIndex++;
			if (column == tempColumnIndex) {
				return Column.Comment.toString();
			}
			throw new IndexOutOfBoundsException("Column index out of bounds: " + column);
		}

		@Override
		public Class<?> getColumnClass(int columnIndex) {
			int tempColumnIndex = 4;
			if (columnIndex == 0) {
				return Integer.class;
			}
			if (columnIndex == 1) {
				return String.class;
			}
			if (columnIndex == 2) {
				return String.class;
			}
			if (columnIndex == 3) {
				return String.class;
			}
			if (columnIndex == 4) {
				return Integer.class;
			}
			for (int i = 0; i < CONFIG.getSessions().size(); i++) {
				tempColumnIndex++;
				if (columnIndex == tempColumnIndex) {
					return Integer.class;
				}
			}
			tempColumnIndex++;
			if (columnIndex == tempColumnIndex) {
				return Integer.class;
			}
			for (int i = 0; i < CONFIG.getSessions().size(); i++) {
				tempColumnIndex++;
				if (columnIndex == tempColumnIndex) {
					return Integer.class;
				}
			}
			for (int i = 0; i < CONFIG.getSessions().size(); i++) {
				tempColumnIndex++;
				if (columnIndex == tempColumnIndex) {
					return Integer.class;
				}
			}
			for (int i = 0; i < CONFIG.getSessions().size(); i++) {
				tempColumnIndex++;
				if (columnIndex == tempColumnIndex) {
					return Bypass.class;
				}
			}
			tempColumnIndex++;
			if (columnIndex == tempColumnIndex) {
				return String.class;
			}
			throw new IndexOutOfBoundsException("Column index out of bounds: " + columnIndex);
		}

		enum Column {
			ID, Method, Host, Path, Code, Length, Diff, Status, Comment;

			static EnumSet<Column> getDefaultSet() {
				return EnumSet.of(ID, Method, Host, Path, Status);
			}
		}
	}

	static final class BypassCellRenderer extends DefaultTableCellRenderer {

		private static final long serialVersionUID = 1L;

		@Override
		public Component getTableCellRendererComponent(JTable table, Object value, boolean isSelected, boolean hasFocus,
				int row, int column) {
			Component c = super.getTableCellRendererComponent(table, value, isSelected, hasFocus, row, column);
			if (value instanceof Bypass && !value.toString().equals(Bypass.NA.toString())) {
				Bypass bypassConstant = (Bypass) value;
				if (bypassConstant == Bypass.SAME) {
					if (!isSelected) {
						c.setBackground(new Color(255, 51, 51, 80));
					}
				}
				if (bypassConstant == Bypass.SIMILAR) {
					if (!isSelected) {
						c.setBackground(new Color(255, 153, 0, 80));
					}
				}
				if (bypassConstant == Bypass.DIFFERENT) {
					if (!isSelected) {
						c.setBackground(new Color(0, 255, 51, 80));
					}
				}
			} else {
				RequestTableModel tableModel = (RequestTableModel) table.getModel();
				OriginalRequestResponse requestResponse = tableModel
						.getOriginalRequestResponse(table.convertRowIndexToModel(row));
				if (requestResponse != null && requestResponse.isMarked()) {
					if (!isSelected) {
						c.setBackground(new Color(255, 255, 0, 120));
					} else {
						c.setBackground(new Color(210, 210, 0, 120));
					}
				} else {
					if (!isSelected) {
						if (row % 2 == 0) {
							c.setBackground(table.getBackground());
						} else {
							c.setBackground(new Color(200, 200, 200, 80));
						}
					}
				}
			}
			return c;
		}
	}

	static final class CustomRowSorter extends TableRowSorter<RequestTableModel> {

		CustomRowSorter(CenterPanel centerPanel, RequestTableModel tableModel, JCheckBox showOnlyMarked,
				JCheckBox showDuplicates, JCheckBox showBypassed, JCheckBox showPotentialBypassed,
				JCheckBox showNotBypassed, JCheckBox showNA, PlaceholderTextField filterText,
				JCheckBox searchInPath, JCheckBox searchInRequest, JCheckBox searchInResponse,
				JCheckBox negativeSearch) {
			super(tableModel);
			showOnlyMarked.addActionListener(e -> tableModel.fireTableDataChanged());
			showDuplicates.addActionListener(e -> tableModel.fireTableDataChanged());
			showBypassed.addActionListener(e -> tableModel.fireTableDataChanged());
			showPotentialBypassed.addActionListener(e -> tableModel.fireTableDataChanged());
			showNotBypassed.addActionListener(e -> tableModel.fireTableDataChanged());
			showNA.addActionListener(e -> tableModel.fireTableDataChanged());
			filterText.addActionListener(e -> tableModel.fireTableDataChanged());
			setMaxSortKeys(1);
			setSortKeys(Collections.singletonList(new RowSorter.SortKey(0, SortOrder.DESCENDING)));

			RowFilter<Object, Object> filter = new RowFilter<Object, Object>() {

				@Override
				public boolean include(Entry<?, ?> entry) {
					if (filterText.getText() != null && !filterText.getText().equals("")) {
						centerPanel.toggleSearchButtonText();
						boolean doShow = false;
						if (searchInPath.isSelected()) {
							boolean contained = entry.getStringValue(3).toString().contains(filterText.getText());
							if ((contained && !negativeSearch.isSelected())
									|| (!contained && negativeSearch.isSelected())) {
								doShow = true;
							}
						}
						if (searchInRequest.isSelected() && !doShow) {
							try {
								int id = Integer.parseInt(entry.getStringValue(0));
								for (Session session : CONFIG.getSessions()) {
									AnalyzerRequestResponse analyzerRequestResponse = session.getRequestResponseMap()
											.get(id);
									if (analyzerRequestResponse.getRequestResponse() != null
											&& analyzerRequestResponse.getRequestResponse().request != null) {
										String request = new String(analyzerRequestResponse.getRequestResponse().request,
												StandardCharsets.ISO_8859_1);
										boolean contained = request.contains(filterText.getText());
										if ((contained && !negativeSearch.isSelected())
												|| (!contained && negativeSearch.isSelected())) {
											doShow = true;
											break;
										}
									}
								}
							} catch (Exception e) {
							}
						}
						if (searchInResponse.isSelected() && !doShow) {
							try {
								int id = Integer.parseInt(entry.getStringValue(0));
								for (Session session : CONFIG.getSessions()) {
									AnalyzerRequestResponse analyzerRequestResponse = session.getRequestResponseMap()
											.get(id);
									if (analyzerRequestResponse.getRequestResponse() != null
											&& analyzerRequestResponse.getRequestResponse().response != null) {
										String response = new String(
												analyzerRequestResponse.getRequestResponse().response,
												StandardCharsets.ISO_8859_1);
										boolean contained = response.contains(filterText.getText());
										if ((contained && !negativeSearch.isSelected())
												|| (!contained && negativeSearch.isSelected())) {
											doShow = true;
											break;
										}
									}
								}
							} catch (Exception e) {
							}
						}
						centerPanel.toggleSearchButtonText();
						if (!doShow && (searchInPath.isSelected() || searchInResponse.isSelected()
								|| searchInRequest.isSelected())) {
							return false;
						}
					}
					if (showOnlyMarked.isSelected()) {
						OriginalRequestResponse requestResponse = tableModel
								.getOriginalRequestResponseById(Integer.parseInt(entry.getStringValue(0)));
						if (requestResponse != null && !requestResponse.isMarked()) {
							return false;
						}
					}
					if (!showDuplicates.isSelected()) {
						String endpoint = entry.getStringValue(1).toString() + entry.getStringValue(2).toString()
								+ entry.getStringValue(3).toString();
						if (tableModel.isDuplicate(Integer.parseInt(entry.getStringValue(0)), endpoint)) {
							return false;
						}
					}
					if (showBypassed.isSelected()) {
						for (int i = entry.getValueCount() - 1; i > 3; i--) {
							if (entry.getStringValue(i).equals(Bypass.SAME.toString())) {
								return true;
							}
						}
					}
					if (showPotentialBypassed.isSelected()) {
						for (int i = entry.getValueCount() - 1; i > 3; i--) {
							if (entry.getStringValue(i).equals(Bypass.SIMILAR.toString())) {
								return true;
							}
						}
					}
					if (showNotBypassed.isSelected()) {
						for (int i = entry.getValueCount() - 1; i > 3; i--) {
							if (entry.getStringValue(i).equals(Bypass.DIFFERENT.toString())) {
								return true;
							}
						}
					}
					if (showNA.isSelected()) {
						for (int i = entry.getValueCount() - 1; i > 3; i--) {
							if (entry.getStringValue(i).equals(Bypass.NA.toString())) {
								return true;
							}
						}
					}
					return false;
				}
			};

			setRowFilter(filter);
		}
	}

	static final class RequestResponsePanel extends JTabbedPane {

		private static final long serialVersionUID = 5940984512441844430L;
		final String TITLE_ORIGINAL = "Original";
		private final HashMap<String, SessionTabbedPane> sessionTabbedPaneMap = new HashMap<>();
		private final CenterPanel centerPanel;
		private final int paneId;
		private int selectedIndex = 0;

		RequestResponsePanel(int paneId, CenterPanel centerPanel) {
			this.paneId = paneId;
			this.centerPanel = centerPanel;
			init();
			addChangeListener(e -> {
				SessionTabbedPane sessionTabbedPane = getSelectedSessionTabbedPane();
				if (sessionTabbedPane != null && sessionTabbedPane.getTabCount() == 2) {
					if (sessionTabbedPane.getSelectedIndex() != selectedIndex) {
						sessionTabbedPane.setSelectedIndex(selectedIndex);
					} else {
						centerPanel.updateDiffPane();
					}
				}
			});
		}

		void init() {
			removeAll();
			SessionTabbedPane originalSessionTabbedPane = new SessionTabbedPane(TITLE_ORIGINAL);
			add(TITLE_ORIGINAL, originalSessionTabbedPane);
			sessionTabbedPaneMap.put(TITLE_ORIGINAL, originalSessionTabbedPane);
			for (Session session : CONFIG.getSessions()) {
				SessionTabbedPane sessionTabbedPane = new SessionTabbedPane(session.getName());
				add(session.getName(), sessionTabbedPane);
				sessionTabbedPaneMap.put(session.getName(), sessionTabbedPane);
			}
			if (paneId == 1 && getTabCount() > 1) {
				setSelectedIndex(1);
			}
		}

		void setRequestMessage(String sessionName, Component component, Object messageEditor) {
			if (sessionTabbedPaneMap.containsKey(sessionName)) {
				sessionTabbedPaneMap.get(sessionName).setRequestMessage(component, messageEditor);
			}
		}

		void setResponseMessage(String sessionName, Component component, Object messageEditor) {
			if (sessionTabbedPaneMap.containsKey(sessionName)) {
				sessionTabbedPaneMap.get(sessionName).setResponseMessage(component, messageEditor);
			}
		}

		String getSelectedSession() {
			return getTitleAt(getSelectedIndex());
		}

		String getSelectedMessage() {
			SessionTabbedPane sessionTabbedPane = getSelectedSessionTabbedPane();
			if (sessionTabbedPane != null) {
				return sessionTabbedPane.getTitleAt(sessionTabbedPane.getSelectedIndex());
			}
			return null;
		}

		SessionTabbedPane getSelectedSessionTabbedPane() {
			return (SessionTabbedPane) getSelectedComponent();
		}

		String getCurrentMessageString() {
			SessionTabbedPane sessionTabbedPane = getSelectedSessionTabbedPane();
			if (sessionTabbedPane != null) {
				return sessionTabbedPane.getCurrentMessageString();
			}
			return null;
		}

		boolean setTabbedPaneIndex(int index) {
			SessionTabbedPane sessionTabbedPane = getSelectedSessionTabbedPane();
			if (sessionTabbedPane != null) {
				if (sessionTabbedPane.getSelectedIndex() != index) {
					if (sessionTabbedPane.getTabCount() > index) {
						sessionTabbedPane.setSelectedIndex(index);
						return true;
					}
				}
			}
			return false;
		}

		class SessionTabbedPane extends JTabbedPane {

			private static final long serialVersionUID = -4100725845615986632L;
			private final String TITLE_REQUEST = "Request";
			private final String TITLE_RESPONSE = "Response";
			private Object requestMessageEditor = null;
			private Object responseMessageEditor = null;
			private byte[] requestBytes = null;
			private byte[] responseBytes = null;

			SessionTabbedPane(String name) {
				add(TITLE_REQUEST, new JPanel());
				add(TITLE_RESPONSE, new JPanel());
				addChangeListener(e -> {
					selectedIndex = getSelectedIndex();
					centerPanel.updateOtherTabbedPane(paneId, getSelectedIndex());
				});
			}

			void setRequestMessage(Component component, Object messageEditor) {
				requestMessageEditor = messageEditor;
				requestBytes = messageBytes(messageEditor);
				setComponentAt(0, component);
			}

			void setResponseMessage(Component component, Object messageEditor) {
				responseMessageEditor = messageEditor;
				responseBytes = messageBytes(messageEditor);
				setComponentAt(1, component);
			}

			byte[] messageBytes(Object messageEditor) {
				try {
					if (messageEditor instanceof MessageEditor) {
						return ((MessageEditor) messageEditor).bytes();
					}
					if (messageEditor instanceof JTextArea) {
						return ((JTextArea) messageEditor).getText().getBytes(StandardCharsets.ISO_8859_1);
					}
				} catch (Exception e) {
				}
				return null;
			}

			String getCurrentMessageString() {
				if (getSelectedIndex() == 0) {
					if (requestMessageEditor != null) {
						byte[] bytes = requestBytes != null ? requestBytes : messageBytes(requestMessageEditor);
						if (bytes != null) {
							return new String(bytes, StandardCharsets.ISO_8859_1);
						}
					}
				}
				if (getSelectedIndex() == 1) {
					if (responseMessageEditor != null) {
						byte[] bytes = responseBytes != null ? responseBytes : messageBytes(responseMessageEditor);
						if (bytes != null) {
							return new String(bytes, StandardCharsets.ISO_8859_1);
						}
					}
				}
				return null;
			}
		}
	}

	static final class CenterPanel extends JPanel {

		private static final long serialVersionUID = 8472627619821851125L;
		private final MainPanel mainPanel;
		private final String TABLE_SETTINGS = "authanalyzer.tableSettings";
		private final JTable table;
		private final JPanel tablePanel = new JPanel(new BorderLayout());
		private final ListSelectionModel selectionModel;
		private final HashSet<RequestTableModel.Column> columnSet = new HashSet<>();
		private RequestTableModel tableModel;
		private CustomRowSorter sorter;
		private final String BUTTON_TEXT_COMPARE_VIEW = "Compare View  \u29C9";
		private final String BUTTON_TEXT_SINGLE_VIEW = "Single View  \u25A2";
		private final String BUTTON_TEXT_EXPAND_DIFF = "Expand Diff View  \u25B7";
		private final String BUTTON_TEXT_COLLAPSE_DIFF = "Collapse Diff View  \u25BD";
		private final RequestResponsePanel tabbedPanel1;
		private final RequestResponsePanel tabbedPanel2;
		private final String TEXT_DIFF_VIEW_DEFAULT = "<strong>Diff View</strong>";
		private final JEditorPane diffPane = new JEditorPane("text/html", TEXT_DIFF_VIEW_DEFAULT);
		private final JButton changeMessageViewButton = new JButton(BUTTON_TEXT_COMPARE_VIEW);
		private final JButton expandDiffButton = new JButton(BUTTON_TEXT_EXPAND_DIFF);
		private final JCheckBox syncTabCheckBox = new JCheckBox("Sync Tabs      ", true);
		private final JCheckBox showDiffCheckBox = new JCheckBox("Show Diff", false);
		private final JScrollPane comparisonScrollPane = new JScrollPane(diffPane);
		private final JSplitPane splitPane;
		private final JButton clearTableButton;
		private final JCheckBox showOnlyMarked = new JCheckBox("Marked", false);
		private final JCheckBox showDuplicates = new JCheckBox("Duplicates", true);
		private final JCheckBox showBypassed = new JCheckBox("Status " + Bypass.SAME.getName(), true);
		private final JCheckBox showPotentialBypassed = new JCheckBox("Status " + Bypass.SIMILAR.getName(), true);
		private final JCheckBox showNotBypassed = new JCheckBox("Status " + Bypass.DIFFERENT.getName(), true);
		private final JCheckBox showNA = new JCheckBox("Status " + Bypass.NA.getName(), true);
		private final PlaceholderTextField filterText;
		private final JPanel topPanel = new JPanel(new BorderLayout());
		private final JLabel tableFilterInfoLabel = new JLabel("", SwingConstants.CENTER);
		private final JLabel pendingRequestsLabel = new JLabel("", SwingConstants.CENTER);
		private final JCheckBox searchInPath = new JCheckBox("Search in Path", true);
		private final JCheckBox searchInRequest = new JCheckBox("Search in Request", false);
		private final JCheckBox searchInResponse = new JCheckBox("Search in Response", false);
		private final JCheckBox negativeSearch = new JCheckBox("Negative Search", false);
		private final JButton searchButton = new JButton("Search");
		private int selectedId = -1;

		CenterPanel(MainPanel mainPanel) {
			this.mainPanel = mainPanel;
			setLayout(new BorderLayout());
			table = new JTable();
			tablePanel.setBorder(BorderFactory.createLineBorder(Color.gray));
			JPanel tableControlPanel = new JPanel(new FlowLayout(FlowLayout.CENTER, 30, 5));
			JButton filterButton = new JButton("Filter");
			filterButton.setToolTipText("Table Filters");
			filterButton.addActionListener(e -> showTableFilterDialog(tableControlPanel));
			filterText = new PlaceholderTextField(20);
			filterText.setPlaceholder("Enter Search Pattern...");
			searchButton.addActionListener(e -> tableModel.fireTableDataChanged());
			JPanel searchPanel = new JPanel();
			searchPanel.add(filterText);
			searchPanel.add(searchButton);
			tableControlPanel.add(searchPanel);
			tableControlPanel.add(filterButton);
			JButton settingsButton = new JButton("\u2699");
			settingsButton.setToolTipText("Show / Hide Columns");
			settingsButton.addActionListener(e -> showTableSettingsDialog(tableControlPanel));
			tableControlPanel.add(settingsButton);
			topPanel.add(tableControlPanel, BorderLayout.NORTH);
			tableFilterInfoLabel.putClientProperty("html.disable", null);
			topPanel.add(tableFilterInfoLabel, BorderLayout.CENTER);
			pendingRequestsLabel.setForeground(new Color(240, 110, 0));
			pendingRequestsLabel.setVisible(false);
			topPanel.add(pendingRequestsLabel, BorderLayout.SOUTH);

			tablePanel.add(
					new JScrollPane(topPanel, JScrollPane.VERTICAL_SCROLLBAR_NEVER,
							JScrollPane.HORIZONTAL_SCROLLBAR_AS_NEEDED),
					BorderLayout.NORTH);

			loadTableSettings();
			initTableWithModel();
			table.setDefaultRenderer(Integer.class, new BypassCellRenderer());
			table.setDefaultRenderer(String.class, new BypassCellRenderer());
			table.setDefaultRenderer(Bypass.class, new BypassCellRenderer());
			tablePanel.add(new JScrollPane(table), BorderLayout.CENTER);

			JPanel tableConfigPanel = new JPanel();
			clearTableButton = new JButton("Clear Table");
			clearTableButton.addActionListener(e -> clearTablePressed());
			tableConfigPanel.add(clearTableButton);
			JButton exportDataButton = new JButton("Export Table Data");
			exportDataButton.addActionListener(e -> {
				new Thread(new Runnable() {
					@Override
					public void run() {
						new DataExportDialog(CenterPanel.this);
					}
				}).start();
			});
			tableConfigPanel.add(exportDataButton);
			tablePanel.add(tableConfigPanel, BorderLayout.SOUTH);

			tabbedPanel1 = new RequestResponsePanel(0, this);
			tabbedPanel2 = new RequestResponsePanel(1, this);
			JPanel messageViewButtons = new JPanel(new FlowLayout(FlowLayout.CENTER, 10, 5));
			messageViewButtons.add(changeMessageViewButton);
			syncTabCheckBox.setEnabled(false);
			messageViewButtons.add(syncTabCheckBox);
			showDiffCheckBox.setEnabled(false);
			messageViewButtons.add(showDiffCheckBox);
			messageViewButtons.add(expandDiffButton);
			JPanel messageViewPanel = new JPanel(new GridBagLayout());
			GridBagConstraints c = new GridBagConstraints();
			c.gridx = 0;
			c.gridy = 0;
			c.fill = GridBagConstraints.HORIZONTAL;
			messageViewPanel.add(messageViewButtons, c);
			c.fill = GridBagConstraints.BOTH;
			c.weightx = 1.0;
			c.weighty = 1.0;
			c.gridy++;
			messageViewPanel.add(tabbedPanel1, c);
			c.gridy++;
			messageViewPanel.add(tabbedPanel2, c);
			tabbedPanel2.setVisible(false);
			c.gridy++;
			diffPane.setEditable(false);
			diffPane.putClientProperty("html.disable", null);
			comparisonScrollPane.setVisible(false);
			messageViewPanel.add(comparisonScrollPane, c);
			expandDiffButton.setEnabled(false);
			changeMessageViewButton.addActionListener(e -> {
				if (changeMessageViewButton.getText().equals(BUTTON_TEXT_COMPARE_VIEW)) {
					changeMessageViewButton.setText(BUTTON_TEXT_SINGLE_VIEW);
					tabbedPanel2.setVisible(true);
					if (showDiffCheckBox.isSelected()) {
						comparisonScrollPane.setVisible(true);
						expandDiffButton.setEnabled(true);
					}
					syncTabCheckBox.setEnabled(true);
					showDiffCheckBox.setEnabled(true);
					changeRequestResponseView(true);
					updateDiffPane();
				} else {
					changeMessageViewButton.setText(BUTTON_TEXT_COMPARE_VIEW);
					tabbedPanel1.setVisible(true);
					tabbedPanel2.setVisible(false);
					comparisonScrollPane.setVisible(false);
					syncTabCheckBox.setEnabled(false);
					showDiffCheckBox.setEnabled(false);
					expandDiffButton.setText(BUTTON_TEXT_EXPAND_DIFF);
					expandDiffButton.setEnabled(false);
				}
			});
			expandDiffButton.addActionListener(e -> {
				if (expandDiffButton.getText().equals(BUTTON_TEXT_EXPAND_DIFF)) {
					expandDiffButton.setText(BUTTON_TEXT_COLLAPSE_DIFF);
					tabbedPanel1.setVisible(false);
					tabbedPanel2.setVisible(false);
					syncTabCheckBox.setEnabled(false);
					showDiffCheckBox.setEnabled(false);
					showDiffCheckBox.setSelected(true);
					comparisonScrollPane.setVisible(true);
				} else {
					expandDiffButton.setText(BUTTON_TEXT_EXPAND_DIFF);
					tabbedPanel1.setVisible(true);
					tabbedPanel2.setVisible(true);
					syncTabCheckBox.setEnabled(true);
					showDiffCheckBox.setEnabled(true);
				}
			});
			showDiffCheckBox.addActionListener(e -> {
				if (showDiffCheckBox.isSelected()) {
					comparisonScrollPane.setVisible(true);
					expandDiffButton.setEnabled(true);
					updateDiffPane();
				} else {
					comparisonScrollPane.setVisible(false);
					expandDiffButton.setEnabled(false);
				}
				SwingUtilities.invokeLater(() -> messageViewPanel.revalidate());
			});

			messageViewPanel.setBorder(BorderFactory.createLineBorder(Color.GRAY));
			tabbedPanel1.setBorder(BorderFactory.createLineBorder(Color.GRAY));
			tabbedPanel2.setBorder(BorderFactory.createLineBorder(Color.GRAY));

			splitPane = new JSplitPane(JSplitPane.HORIZONTAL_SPLIT, tablePanel, messageViewPanel);
			splitPane.setDividerSize(5);
			add(splitPane, BorderLayout.CENTER);

			selectionModel = table.getSelectionModel();
			selectionModel.addListSelectionListener(new ListSelectionListener() {
				@Override
				public void valueChanged(ListSelectionEvent e) {
					changeRequestResponseView(false);
				}
			});
			setupTableContextMenu();
		}

		private void loadTableSettings() {
			String savedSettings = Setting.settings.get(TABLE_SETTINGS, null);
			if (savedSettings != null) {
				String[] split = savedSettings.split(",");
				for (String columnAsString : split) {
					for (RequestTableModel.Column column : RequestTableModel.Column.values()) {
						if (columnAsString.equals(column.toString())) {
							columnSet.add(column);
						}
					}
				}
			} else {
				for (RequestTableModel.Column column : RequestTableModel.Column.getDefaultSet()) {
					columnSet.add(column);
				}
			}
		}

		void updateOtherTabbedPane(int tabbedPaneId, int index) {
			if (syncTabCheckBox.isSelected()) {
				boolean pending = false;
				if (tabbedPaneId == 0) {
					pending = tabbedPanel2.setTabbedPaneIndex(index);
				}
				if (tabbedPaneId == 1) {
					pending = tabbedPanel1.setTabbedPaneIndex(index);
				}
				if (!pending) {
					updateDiffPane();
				}
			} else {
				updateDiffPane();
			}
		}

		void updateDiffPane() {
			if (changeMessageViewButton.getText().equals(BUTTON_TEXT_SINGLE_VIEW) && showDiffCheckBox.isSelected()) {
				String msg1 = tabbedPanel1.getCurrentMessageString();
				String msg2 = tabbedPanel2.getCurrentMessageString();
				if (msg1 == null || msg2 == null) {
					diffPane.setText(TEXT_DIFF_VIEW_DEFAULT);
				} else {
					if (msg1.length() > 200000 || msg2.length() > 200000) {
						diffPane.setText(getHTMLCenterText("Message is too big. Can not calculate differences."));
					} else {
						diffPane.setText(getHTMLCenterText("Calculating differences..."));
						new Thread(new Runnable() {
							@Override
							public void run() {
								LinkedList<Dmp.Diff> diffs = Dmp.diffMain(msg1, msg2);
								final String diffPaneText = getHTMLfromDiff(diffs);
								diffPane.setText(diffPaneText);
								SwingUtilities.invokeLater(new Runnable() {
									@Override
									public void run() {
										comparisonScrollPane.getVerticalScrollBar().setValue(0);
										comparisonScrollPane.getHorizontalScrollBar().setValue(0);
										revalidate();
									}
								});
							}
						}).start();
					}
				}
			}
		}

		private String getHTMLfromDiff(LinkedList<Dmp.Diff> diff) {
			int inserts = 0;
			int deletes = 0;
			StringBuilder document = new StringBuilder();
			for (Dmp.Diff currentDiff : diff) {
				String text = currentDiff.text.replace("<", "&lt;").replace("\n", "<br>");
				if (currentDiff.operation == Dmp.Operation.INSERT) {
					document.append("<span style='background-color:#c2f9c2;color:#000000;'>").append(text)
							.append("</span>");
					inserts++;
				}
				if (currentDiff.operation == Dmp.Operation.DELETE) {
					document.append("<span style='background-color:#ffb2b2;color:#000000;'>").append(text)
							.append("</span>");
					deletes++;
				}
				if (currentDiff.operation == Dmp.Operation.EQUAL) {
					document.append("<span>").append(text).append("</span>");
				}
			}
			String headerText = "";
			String selectedSession1 = tabbedPanel1.getSelectedSession();
			String selectedMsg1 = tabbedPanel1.getSelectedMessage();
			String selectedSession2 = tabbedPanel2.getSelectedSession();
			String selectedMsg2 = tabbedPanel2.getSelectedMessage();
			if (selectedSession1 != null && selectedSession2 != null && selectedMsg1 != null && selectedMsg2 != null) {
				headerText = "<span><strong>Diff: " + selectedSession1 + " (" + selectedMsg1 + ") &#x2794; "
						+ selectedSession2 + " (" + selectedMsg2 + ")</strong></span>";
				headerText += "<p><span style='background-color:#c2f9c2;color:#000000;'>Inserts: " + inserts
						+ "</span>&nbsp;&nbsp;&nbsp;<span style='background:#ffb2b2;color:#000000;'>Deletes: "
						+ deletes + "</span></p>";
			}
			return headerText + "<p style ='font-family: Courier New,font-size:13pt;'>" + document.toString()
					+ "</p>";
		}

		private String getHTMLCenterText(String content) {
			return "<br><br><br><center>" + content + "</center>";
		}

		private void setupTableContextMenu() {
			table.addMouseListener(new MouseAdapter() {
				@Override
				public void mouseReleased(MouseEvent event) {
					if (event.getButton() == MouseEvent.BUTTON3) {
						int[] rows = table.getSelectedRows();
						if (rows.length > 0) {
							JPopupMenu contextMenu = new JPopupMenu();
							final ArrayList<OriginalRequestResponse> requestResponseList = new ArrayList<>();
							String appendix = "";
							if (rows.length > 1) {
								appendix = "s";
							}
							for (int row : rows) {
								requestResponseList
										.add(tableModel.getOriginalRequestResponse(table.convertRowIndexToModel(row)));
							}
							JMenuItem unmarkRowItem = new JMenuItem("Unmark Row" + appendix);
							unmarkRowItem.addActionListener(e -> {
								for (OriginalRequestResponse requestResponse : requestResponseList) {
									requestResponse.setMarked(false);
								}
							});
							JMenuItem markRowItem = new JMenuItem("Mark Row" + appendix);
							markRowItem.addActionListener(e -> {
								for (OriginalRequestResponse requestResponse : requestResponseList) {
									requestResponse.setMarked(true);
								}
							});
							JMenuItem repeatRequestItem = new JMenuItem("Repeat Request" + appendix);
							repeatRequestItem.addActionListener(e -> {
								Collections.sort(requestResponseList);
								List<Msg> messages = new ArrayList<>();
								for (OriginalRequestResponse requestResponse : requestResponseList) {
									messages.add(requestResponse.getRequestResponse());
								}
								GenericHelper.repeatRequests(messages, mainPanel.getConfigurationPanel());
							});
							JMenuItem deleteRowItem = new JMenuItem("Delete Row" + appendix);
							deleteRowItem.addActionListener(e -> {
								for (OriginalRequestResponse requestResponse : requestResponseList) {
									tableModel.deleteRequestResponse(requestResponse);
								}
							});
							JMenuItem commentItem = new JMenuItem("Comment");
							commentItem.addActionListener(e -> {
								if (requestResponseList.size() > 0) {
									JTextArea commentTextArea = new JTextArea(requestResponseList.get(0).getComment(),
											2, 8);
									JOptionPane.showMessageDialog(commentItem, new JScrollPane(commentTextArea),
											"Comment", JOptionPane.INFORMATION_MESSAGE);
									for (OriginalRequestResponse requestResponse : requestResponseList) {
										requestResponse.setComment(commentTextArea.getText());
									}
								}
							});
							if (rows.length == 1) {
								if (requestResponseList.get(0).isMarked()) {
									contextMenu.add(unmarkRowItem);
								} else {
									contextMenu.add(markRowItem);
								}
							} else {
								contextMenu.add(markRowItem);
								contextMenu.add(unmarkRowItem);
							}
							contextMenu.add(repeatRequestItem);
							contextMenu.add(deleteRowItem);
							contextMenu.add(commentItem);
							contextMenu.show(event.getComponent(), event.getX(), event.getY());
						}
					}
				}
			});
		}

		void initCenterPanel() {
			initTableWithModel();
			tabbedPanel1.init();
			tabbedPanel2.init();
			selectedId = -1;
			diffPane.setText(TEXT_DIFF_VIEW_DEFAULT);
			splitPane.setResizeWeight(0.5d);
		}

		void clearTablePressed() {
			if (CONFIG.isRunning()) {
				CONFIG.getAnalyzerThreadExecutor().execute(new Runnable() {
					@Override
					public void run() {
						clearTable();
					}
				});
			} else {
				clearTable();
			}
		}

		void clearTable() {
			CONFIG.clearSessionRequestMaps();
			tableModel.clearRequestMap();
			selectedId = -1;
			diffPane.setText(TEXT_DIFF_VIEW_DEFAULT);
		}

		ArrayList<OriginalRequestResponse> getFilteredRequestResponseList() {
			ArrayList<OriginalRequestResponse> list = new ArrayList<>();
			for (int row = 0; row < table.getRowCount(); row++) {
				OriginalRequestResponse requestResponse = tableModel
						.getOriginalRequestResponse(table.convertRowIndexToModel(row));
				list.add(requestResponse);
			}
			return list;
		}

		void toggleSearchButtonText() {
			if (searchButton.getForeground().getRGB() != new Color(240, 110, 0).getRGB()) {
				searchButton.setForeground(new Color(240, 110, 0));
			} else {
				searchButton.setForeground(null);
			}
		}

		RequestTableModel tableModelOf() {
			return tableModel;
		}

		private void initTableWithModel() {
			tableModel = new RequestTableModel();
			table.setModel(tableModel);
			CONFIG.setTableModel(tableModel);
			sorter = new CustomRowSorter(this, tableModel, showOnlyMarked, showDuplicates, showBypassed,
					showPotentialBypassed, showNotBypassed, showNA, filterText, searchInPath, searchInRequest,
					searchInResponse, negativeSearch);
			sorter.addRowSorterListener(new RowSorterListener() {
				@Override
				public void sorterChanged(RowSorterEvent e) {
					updateTableFilterInfo();
				}
			});
			table.setRowSorter(sorter);
			updateColumnWidths();
		}

		private void updateTableFilterInfo() {
			if (table.getRowCount() < tableModel.getRowCount()) {
				String text = "<html><h3 style='color:red;'>Table Filtered: " + table.getRowCount() + "/"
						+ tableModel.getRowCount() + " Entries Visible...</h3></html>";
				tableFilterInfoLabel.setText(text);
				tableFilterInfoLabel.setVisible(true);
			} else {
				tableFilterInfoLabel.setVisible(false);
			}
			tablePanel.revalidate();
		}

		void updateAmountOfPendingRequests(int amountOfPendingRequests) {
			if (amountOfPendingRequests == 0) {
				pendingRequestsLabel.setVisible(false);
			} else {
				pendingRequestsLabel.setVisible(true);
				pendingRequestsLabel.setText("Pending Requests Queue: " + amountOfPendingRequests);
			}
		}

		private void changeRequestResponseView(boolean force) {
			if (table.getSelectedRow() != -1) {
				int modelRowIndex = table.convertRowIndexToModel(table.getSelectedRow());
				OriginalRequestResponse originalRequestResponse = tableModel.getOriginalRequestResponse(modelRowIndex);
				if (force || (originalRequestResponse != null && selectedId != originalRequestResponse.getId())) {
					if (originalRequestResponse == null) {
						return;
					}
					selectedId = originalRequestResponse.getId();
					boolean compareViewVisible = changeMessageViewButton.getText().equals(BUTTON_TEXT_SINGLE_VIEW);
					Msg original = originalRequestResponse.getRequestResponse();
					Component req1 = requestViewer(original, original.request);
					tabbedPanel1.setRequestMessage(tabbedPanel1.TITLE_ORIGINAL, req1, req1);
					if (compareViewVisible) {
						Component req2 = requestViewer(original, original.request);
						tabbedPanel2.setRequestMessage(tabbedPanel1.TITLE_ORIGINAL, req2, req2);
					}
					if (original.response != null) {
						Component resp1 = responseViewer(original, original.response);
						tabbedPanel1.setResponseMessage(tabbedPanel1.TITLE_ORIGINAL, resp1, resp1);
						if (compareViewVisible) {
							Component resp2 = responseViewer(original, original.response);
							tabbedPanel2.setResponseMessage(tabbedPanel1.TITLE_ORIGINAL, resp2, resp2);
						}
					} else {
						tabbedPanel1.setResponseMessage(tabbedPanel1.TITLE_ORIGINAL,
								getMessageViewLabel(originalRequestResponse.getInfoText()), null);
						if (compareViewVisible) {
							tabbedPanel2.setResponseMessage(tabbedPanel1.TITLE_ORIGINAL,
									getMessageViewLabel(originalRequestResponse.getInfoText()), null);
						}
					}

					for (Session session : CONFIG.getSessions()) {
						AnalyzerRequestResponse analyzerRequestResponse = session.getRequestResponseMap()
								.get(originalRequestResponse.getId());
						if (analyzerRequestResponse == null) {
							continue;
						}
						Msg sessionRequestResponse = analyzerRequestResponse.getRequestResponse();
						if (sessionRequestResponse != null) {
							Component sreq1 = requestViewer(sessionRequestResponse, sessionRequestResponse.request);
							Component sresp1 = responseViewer(sessionRequestResponse, sessionRequestResponse.response);
							Component sreq2 = requestViewer(sessionRequestResponse, sessionRequestResponse.request);
							Component sresp2 = responseViewer(sessionRequestResponse, sessionRequestResponse.response);
							tabbedPanel1.setRequestMessage(session.getName(), sreq1, sreq1);
							if (compareViewVisible) {
								tabbedPanel2.setRequestMessage(session.getName(), sreq2, sreq2);
							}
							tabbedPanel1.setResponseMessage(session.getName(), sresp1, sresp1);
							if (compareViewVisible) {
								tabbedPanel2.setResponseMessage(session.getName(), sresp2, sresp2);
							}
						} else {
							tabbedPanel1.setRequestMessage(session.getName(),
									getMessageViewLabel(analyzerRequestResponse.getInfoText()), null);
							tabbedPanel1.setResponseMessage(session.getName(),
									getMessageViewLabel(analyzerRequestResponse.getInfoText()), null);
							if (compareViewVisible) {
								tabbedPanel2.setRequestMessage(session.getName(),
										getMessageViewLabel(analyzerRequestResponse.getInfoText()), null);
								tabbedPanel2.setResponseMessage(session.getName(),
										getMessageViewLabel(analyzerRequestResponse.getInfoText()), null);
							}
						}
					}
					updateDiffPane();
					SwingUtilities.invokeLater(() -> revalidate());
				}
			}
		}

		private Component requestViewer(Msg message, byte[] bytes) {
			if (bytes == null) {
				return getMessageViewLabel(null);
			}
			try {
				if (ctx != null) {
					MessageEditor editor = new MessageEditor(ctx, MessageEditor.REQUEST, false);
					editor.setMessage(message.service, new HttpMessage(bytes));
					return editor;
				}
			} catch (Exception e) {
			}
			JTextArea area = new JTextArea(new String(bytes, StandardCharsets.ISO_8859_1));
			area.setEditable(false);
			return area;
		}

		private Component responseViewer(Msg message, byte[] bytes) {
			if (bytes == null) {
				return getMessageViewLabel(null);
			}
			try {
				if (ctx != null) {
					MessageEditor editor = new MessageEditor(ctx, MessageEditor.RESPONSE, false);
					editor.setMessage(message.service, new HttpMessage(bytes));
					return editor;
				}
			} catch (Exception e) {
			}
			JTextArea area = new JTextArea(new String(bytes, StandardCharsets.ISO_8859_1));
			area.setEditable(false);
			return area;
		}

		private JLabel getMessageViewLabel(String text) {
			String labelText = "";
			if (text != null) {
				labelText = text;
			}
			return new JLabel(labelText, JLabel.CENTER);
		}

		private void updateColumnWidths() {
			for (RequestTableModel.Column column : RequestTableModel.Column.values()) {
				if (!columnSet.contains(column)) {
					for (int i = 0; i < table.getColumnModel().getColumnCount(); i++) {
						String columnName = table.getColumnModel().getColumn(i).getHeaderValue().toString();
						if (columnName.endsWith(column.toString())) {
							table.getColumnModel().getColumn(i).setMinWidth(0);
							table.getColumnModel().getColumn(i).setMaxWidth(0);
						}
					}
				} else {
					if (column == RequestTableModel.Column.ID) {
						table.getColumnModel().getColumn(getColumnIdByName(RequestTableModel.Column.ID))
								.setMaxWidth(40);
						table.getColumnModel().getColumn(getColumnIdByName(RequestTableModel.Column.ID))
								.setPreferredWidth(40);
					} else if (column == RequestTableModel.Column.Host) {
						table.getColumnModel().getColumn(getColumnIdByName(RequestTableModel.Column.Host))
								.setMaxWidth(10000);
						table.getColumnModel().getColumn(getColumnIdByName(RequestTableModel.Column.Host))
								.setPreferredWidth(200);
					} else if (column == RequestTableModel.Column.Path) {
						table.getColumnModel().getColumn(getColumnIdByName(RequestTableModel.Column.Path))
								.setMaxWidth(10000);
						table.getColumnModel().getColumn(getColumnIdByName(RequestTableModel.Column.Path))
								.setPreferredWidth(400);
					} else {
						for (int i = 0; i < table.getColumnModel().getColumnCount(); i++) {
							String currentColumnName = table.getColumnModel().getColumn(i).getHeaderValue().toString();
							if (currentColumnName.endsWith(column.toString())) {
								table.getColumnModel().getColumn(i).setMaxWidth(10000);
								table.getColumnModel().getColumn(i).setPreferredWidth(80);
							}
						}
					}
				}
			}
		}

		private int getColumnIdByName(RequestTableModel.Column columnName) {
			for (int i = 0; i < table.getColumnModel().getColumnCount(); i++) {
				String currentColumnName = table.getColumnModel().getColumn(i).getHeaderValue().toString();
				if (currentColumnName.endsWith(columnName.toString())) {
					return i;
				}
			}
			return -1;
		}

		private void showTableFilterDialog(Component parent) {
			JPanel inputPanel = new JPanel();
			inputPanel.setLayout(new BoxLayout(inputPanel, BoxLayout.PAGE_AXIS));
			inputPanel.add(new JLabel("Table Filters"));
			inputPanel.add(showOnlyMarked);
			inputPanel.add(showDuplicates);
			inputPanel.add(showBypassed);
			inputPanel.add(showPotentialBypassed);
			inputPanel.add(showNotBypassed);
			inputPanel.add(showNA);

			inputPanel.add(new JLabel(" "));
			inputPanel.add(new JSeparator(SwingConstants.HORIZONTAL));
			inputPanel.add(new JLabel(" "));
			inputPanel.add(new JLabel("Search Options"));
			inputPanel.add(searchInPath);
			inputPanel.add(searchInRequest);
			inputPanel.add(searchInResponse);
			inputPanel.add(negativeSearch);
			JOptionPane.showConfirmDialog(parent, inputPanel, "Table Filters", JOptionPane.CLOSED_OPTION);
		}

		private void showTableSettingsDialog(Component parent) {
			JPanel inputPanel = new JPanel();
			inputPanel.setLayout(new BoxLayout(inputPanel, BoxLayout.PAGE_AXIS));
			inputPanel.add(new JLabel("Show Columns"));
			for (RequestTableModel.Column column : RequestTableModel.Column.values()) {
				JCheckBox columnCheckBox = new JCheckBox(column.toString());
				columnCheckBox.setSelected(columnSet.contains(column));
				columnCheckBox.addActionListener(e -> {
					if (columnCheckBox.isSelected()) {
						columnSet.add(column);
					} else {
						columnSet.remove(column);
					}
					updateColumnWidths();
				});
				inputPanel.add(columnCheckBox);
			}
			JOptionPane.showConfirmDialog(parent, inputPanel, "Show / Hide Columns", JOptionPane.CLOSED_OPTION);
			String saveString = columnSet.toString().replaceAll(" ", "").replace("[", "").replace("]", "");
			Setting.settings.set(TABLE_SETTINGS, saveString);
		}
	}

	static final class SettingsDialog extends JDialog {

		private static final long serialVersionUID = -1481627857573067086L;
		private final GridLayout layout;

		SettingsDialog(Component parent) {
			setTitle(EXTENSION_NAME + " - Settings");
			JPanel dialogPanel = (JPanel) getContentPane();
			dialogPanel.setBorder(new EmptyBorder(10, 10, 10, 10));
			layout = new GridLayout(1, 2, 5, 5);
			dialogPanel.setLayout(layout);

			for (Setting.Item item : Setting.Item.values()) {
				addSettingElement(item);
			}

			add(new JLabel(""));
			JButton closeButton = new JButton("OK");
			closeButton.addActionListener(e -> dispose());
			JPanel buttonPanel = new JPanel(new FlowLayout(FlowLayout.RIGHT));
			buttonPanel.add(closeButton);
			add(buttonPanel);

			setDefaultCloseOperation(WindowConstants.DISPOSE_ON_CLOSE);
			setVisible(true);
			pack();
			setLocationRelativeTo(parent);
		}

		private void addSettingElement(Setting.Item item) {
			layout.setRows(layout.getRows() + 1);
			add(new JLabel(item.getDescription() + ": "));
			if (item.getType() == Setting.Type.ARRAY || item.getType() == Setting.Type.STRING) {
				PlaceholderTextField inputField = new PlaceholderTextField();
				String currentValue = Setting.getValueAsString(item);
				inputField.setText(currentValue);
				inputField.addFocusListener(new FocusAdapter() {
					@Override
					public void focusLost(FocusEvent e) {
						super.focusLost(e);
						Setting.setValue(item, inputField.getText());
					}
				});
				add(inputField);
			}
			if (item.getType() == Setting.Type.BOOLEAN) {
				JCheckBox checkBox = new JCheckBox();
				boolean currentValue = Setting.getValueAsBoolean(item);
				checkBox.setSelected(currentValue);
				checkBox.addActionListener(e -> Setting.setValue(item, String.valueOf(checkBox.isSelected())));
				add(checkBox);
			}
			if (item.getType() == Setting.Type.INTEGER) {
				JSpinner integerField = new JSpinner();
				((SpinnerNumberModel) integerField.getModel()).setMinimum(item.getRange().getMinimum());
				((SpinnerNumberModel) integerField.getModel()).setMaximum(item.getRange().getMaximum());
				((SpinnerNumberModel) integerField.getModel()).setStepSize(1);
				int currentValue = Setting.getValueAsInteger(item);
				integerField.setValue(currentValue);
				integerField.addChangeListener(e -> Setting.setValue(item, String.valueOf(integerField.getValue())));
				add(integerField);
			}
		}
	}

	static final class TokenSettingsDialog {

		TokenSettingsDialog(TokenPanel tokenPanel) {
			JTextField aliases;
			JPanel inputPanel = new JPanel();
			inputPanel.setLayout(new BoxLayout(inputPanel, BoxLayout.PAGE_AXIS));
			JPanel extractPanel = new JPanel();
			extractPanel.setLayout(new BoxLayout(extractPanel, BoxLayout.PAGE_AXIS));
			JLabel generalSettingsText = new JLabel("<html><strong>General Settings</strong></html>");
			generalSettingsText.putClientProperty("html.disable", null);
			inputPanel.add(generalSettingsText);

			JCheckBox removeTokenCheckBox = new JCheckBox("Remove Parameter");
			removeTokenCheckBox.setSelected(tokenPanel.isRemoveToken());
			inputPanel.add(removeTokenCheckBox);
			JLabel infoLabel;
			if (removeTokenCheckBox.isSelected()) {
				infoLabel = new JLabel("<html><strong>Remove Parameter at</strong></html>");
			} else {
				infoLabel = new JLabel("<html><strong>Replace Parameter at</strong></html>");
			}
			JCheckBox addParameterCheckBox = new JCheckBox("Add Parameter if not Exists");
			addParameterCheckBox.setSelected(tokenPanel.isAddTokenIfNotExists());
			addParameterCheckBox.setEnabled(!removeTokenCheckBox.isSelected());
			if (addParameterCheckBox.isSelected()) {
				infoLabel.setText("<html><strong>Replace / Add Parameter at</strong></html>");
			} else {
				infoLabel.setText("<html><strong>Replace Parameter at</strong></html>");
			}
			addParameterCheckBox.addActionListener(e -> {
				if (addParameterCheckBox.isSelected()) {
					tokenPanel.setAddTokenIfNotExists(true);
					removeTokenCheckBox.setEnabled(false);
					infoLabel.setText("<html><strong>Replace / Add Parameter at</strong></html>");
				} else {
					tokenPanel.setAddTokenIfNotExists(false);
					removeTokenCheckBox.setEnabled(true);
					infoLabel.setText("<html><strong>Replace Parameter at</strong></html>");
				}
			});
			inputPanel.add(addParameterCheckBox);

			JCheckBox urlEncodeTokenValue = new JCheckBox("URL Encode Value");
			urlEncodeTokenValue.setSelected(tokenPanel.isUrlEncoded());
			urlEncodeTokenValue.setEnabled(!removeTokenCheckBox.isSelected());
			urlEncodeTokenValue.addActionListener(e -> tokenPanel.setUrlEncoded(urlEncodeTokenValue.isSelected()));
			inputPanel.add(urlEncodeTokenValue);

			JCheckBox urlDecodeTokenValue = new JCheckBox("URL Decode Value");
			urlDecodeTokenValue.setSelected(tokenPanel.isUrlDecoded());
			urlDecodeTokenValue.setEnabled(!removeTokenCheckBox.isSelected());
			urlDecodeTokenValue.addActionListener(e -> tokenPanel.setUrlDecoded(urlDecodeTokenValue.isSelected()));
			inputPanel.add(urlDecodeTokenValue);

			JCheckBox caseSensitiveTokenNameCheckBox = new JCheckBox("Case Sensitive Parameter Name");
			caseSensitiveTokenNameCheckBox.setSelected(tokenPanel.isCaseSensitiveTokenName());
			caseSensitiveTokenNameCheckBox.addActionListener(
					e -> tokenPanel.setCaseSensitiveTokenName(caseSensitiveTokenNameCheckBox.isSelected()));
			inputPanel.add(caseSensitiveTokenNameCheckBox);

			inputPanel.add(new JLabel(" "));
			inputPanel.add(new JSeparator(JSeparator.HORIZONTAL));
			inputPanel.add(new JLabel(" "));
			infoLabel.putClientProperty("html.disable", null);
			inputPanel.add(infoLabel);
			for (TokenLocation tokenLocation : TokenLocation.values()) {
				JCheckBox locationCheckBox = new JCheckBox(tokenLocation.getName());
				locationCheckBox.setSelected(tokenPanel.getTokenLocationSet().contains(tokenLocation));
				locationCheckBox.addActionListener(e -> {
					if (locationCheckBox.isSelected()) {
						tokenPanel.getTokenLocationSet().add(tokenLocation);
					} else {
						tokenPanel.getTokenLocationSet().remove(tokenLocation);
					}
				});
				inputPanel.add(locationCheckBox);
			}
			inputPanel.add(extractPanel);

			inputPanel.add(new JLabel(" "));
			inputPanel.add(new JSeparator(JSeparator.HORIZONTAL));
			inputPanel.add(new JLabel(" "));
			JLabel paramAliases = new JLabel("<html><strong>Parameter Aliases (Comma seperated)</strong></html>");
			paramAliases.putClientProperty("html.disable", null);
			inputPanel.add(paramAliases);
			aliases = new JTextField(tokenPanel.getAliases(), 16);
			inputPanel.add(aliases);

			removeTokenCheckBox.addActionListener(e -> {
				tokenPanel.setFieldsEnabledDisabled();
				tokenPanel.setIsRemoveToken(removeTokenCheckBox.isSelected());
				setChildComponentsEnabled(extractPanel, !removeTokenCheckBox.isSelected());
				if (removeTokenCheckBox.isSelected()) {
					infoLabel.setText("<html><strong>Remove Parameter at</strong></html>");
					addParameterCheckBox.setEnabled(false);
					urlEncodeTokenValue.setEnabled(false);
				} else {
					infoLabel.setText("<html><strong>Replace Parameter at</strong></html>");
					addParameterCheckBox.setEnabled(true);
					urlEncodeTokenValue.setEnabled(true);
				}
			});

			if (tokenPanel.isSelectedItem(tokenPanel.OPTION_FROM_TO_STRING)
					|| tokenPanel.isSelectedItem(tokenPanel.OPTION_AUTO_EXTRACT)) {
				extractPanel.add(new JLabel(" "));
				extractPanel.add(new JSeparator(JSeparator.HORIZONTAL));
				extractPanel.add(new JLabel(" "));
				JLabel tryToExtractValueFromLabel = new JLabel("<html><strong>Try to extract value from</strong></html>");
				tryToExtractValueFromLabel.putClientProperty("html.disable", null);
				extractPanel.add(tryToExtractValueFromLabel);
				if (tokenPanel.isSelectedItem(tokenPanel.OPTION_AUTO_EXTRACT)) {
					for (AutoExtractLocation autoExtractLocation : AutoExtractLocation.values()) {
						JCheckBox locationCheckBox = new JCheckBox(autoExtractLocation.getName());
						locationCheckBox.setSelected(
								tokenPanel.getAutoExtractLocationSet().contains(autoExtractLocation));
						locationCheckBox.addActionListener(e -> {
							if (locationCheckBox.isSelected()) {
								tokenPanel.getAutoExtractLocationSet().add(autoExtractLocation);
							} else {
								tokenPanel.getAutoExtractLocationSet().remove(autoExtractLocation);
							}
						});
						extractPanel.add(locationCheckBox);
					}
				}
				if (tokenPanel.isSelectedItem(tokenPanel.OPTION_FROM_TO_STRING)) {
					final ArrayList<JCheckBox> locationCheckBoxList = new ArrayList<>();
					for (FromToExtractLocation fromToExtractLocation : FromToExtractLocation.values()) {
						JCheckBox locationCheckBox = new JCheckBox(fromToExtractLocation.getName());
						locationCheckBox
								.setSelected(tokenPanel.getFromToExtractLocationSet().contains(fromToExtractLocation));
						if (fromToExtractLocation == FromToExtractLocation.ALL) {
							locationCheckBox.addActionListener(e -> {
								if (locationCheckBox.isSelected()) {
									tokenPanel.getFromToExtractLocationSet().add(fromToExtractLocation);
									for (JCheckBox checkBox : locationCheckBoxList) {
										checkBox.setEnabled(false);
									}
								} else {
									tokenPanel.getFromToExtractLocationSet().remove(fromToExtractLocation);
									for (JCheckBox checkBox : locationCheckBoxList) {
										checkBox.setEnabled(true);
									}
								}
							});
						} else {
							if (fromToExtractLocation != FromToExtractLocation.HEADER
									&& fromToExtractLocation != FromToExtractLocation.BODY) {
								locationCheckBoxList.add(locationCheckBox);
								locationCheckBox.setEnabled(
										!tokenPanel.getFromToExtractLocationSet().contains(FromToExtractLocation.ALL));
							}
							locationCheckBox.addActionListener(e -> {
								if (locationCheckBox.isSelected()) {
									tokenPanel.getFromToExtractLocationSet().add(fromToExtractLocation);
								} else {
									tokenPanel.getFromToExtractLocationSet().remove(fromToExtractLocation);
								}
							});
						}
						extractPanel.add(locationCheckBox);
					}
				}
			}
			setChildComponentsEnabled(extractPanel, !removeTokenCheckBox.isSelected());
			JOptionPane.showConfirmDialog(tokenPanel, inputPanel,
					"Parameter Settings for " + tokenPanel.getTokenName(), JOptionPane.CLOSED_OPTION);

			tokenPanel.setAliases(aliases.getText());
		}

		private void setChildComponentsEnabled(JPanel parent, boolean enabled) {
			for (int i = 0; i < parent.getComponentCount(); i++) {
				parent.getComponent(i).setEnabled(enabled);
			}
		}
	}

	static final class MatchAndReplaceDialog extends JDialog {

		private static final long serialVersionUID = 7866009243313757748L;
		private final int TEXTFIELD_WIDH = 25;
		private final JPanel listPanel = (JPanel) getContentPane();
		private final GridBagConstraints c = new GridBagConstraints();
		private final ArrayList<MatchAndReplace> matchAndReplaceList;
		private final String INFO_TEXT;
		private final PlaceholderTextField matchInputText = new PlaceholderTextField(TEXTFIELD_WIDH);
		private final PlaceholderTextField replaceInputText = new PlaceholderTextField(TEXTFIELD_WIDH);
		private final JButton addEntryButton = new JButton("\u2795");
		private final JButton okButton = new JButton("OK");

		MatchAndReplaceDialog(SessionPanel sessionPanel) {
			matchAndReplaceList = sessionPanel.getMatchAndReplaceList();
			INFO_TEXT = "Specify Match and Replace rules (string literals) for all repeated requests of the session \""
					+ sessionPanel.getSessionName() + "\"";
			listPanel.setLayout(new GridBagLayout());
			listPanel.setBorder(new EmptyBorder(10, 10, 10, 10));

			addEntryButton.addActionListener(e -> {
				addMatchAndReplace(matchInputText.getText(), replaceInputText.getText());
				updateMatchAndReplaceList();
				pack();
			});
			updateMatchAndReplaceList();
			setDefaultCloseOperation(WindowConstants.DISPOSE_ON_CLOSE);
			setVisible(true);
			setTitle("Match and Replace for Session " + sessionPanel.getSessionName());
			pack();
			setLocationRelativeTo(sessionPanel);

			okButton.addActionListener(e -> {
				addMatchAndReplace(matchInputText.getText(), replaceInputText.getText());
				dispose();
			});

			addWindowListener(new WindowAdapter() {
				@Override
				public void windowClosed(WindowEvent e) {
					sessionPanel.updateMatchAndReplaceButtonText();
				}
			});
		}

		private void updateMatchAndReplaceList() {
			listPanel.removeAll();
			c.fill = GridBagConstraints.HORIZONTAL;
			c.insets = new Insets(0, 5, 20, 0);
			c.gridx = 0;
			c.gridy = 0;
			c.gridwidth = 3;
			listPanel.add(new JLabel(INFO_TEXT), c);
			c.insets = new Insets(0, 5, 5, 0);
			c.gridwidth = 1;
			c.gridy++;
			listPanel.add(new JLabel("Match:"), c);
			c.gridx = 1;
			listPanel.add(new JLabel("Replace:"), c);
			c.gridx = 0;
			c.gridy++;
			listPanel.add(matchInputText, c);
			c.gridx = 1;
			listPanel.add(replaceInputText, c);
			c.gridx = 2;
			listPanel.add(addEntryButton, c);

			c.gridy++;
			for (MatchAndReplace matchAndReplace : matchAndReplaceList) {
				c.gridx = 0;
				listPanel.add(getFormattedLabel(matchAndReplace.getMatch()), c);
				c.gridx = 1;
				listPanel.add(getFormattedLabel(matchAndReplace.getReplace()), c);
				JButton deleteEntryBtn = new JButton("\u2715");
				deleteEntryBtn.addActionListener(e -> {
					removeGivenMatch(matchAndReplace.getMatch());
					updateMatchAndReplaceList();
					pack();
				});
				c.gridx = 2;
				listPanel.add(deleteEntryBtn, c);
				c.gridy++;
			}
			c.insets = new Insets(10, 5, 10, 0);
			listPanel.add(okButton, c);
			listPanel.revalidate();
			listPanel.repaint();
			pack();
		}

		private JLabel getFormattedLabel(String text) {
			String formattedText;
			if (text.length() > 28) {
				formattedText = text.substring(0, 25) + "...";
			} else {
				formattedText = text;
			}
			JLabel label = new JLabel(formattedText);
			label.setToolTipText(text);
			return label;
		}

		private void addMatchAndReplace(String matchText, String replaceText) {
			if (!matchText.equals("") && !replaceText.equals("")) {
				removeGivenMatch(matchText);
				matchAndReplaceList.add(new MatchAndReplace(matchText, replaceText));
			}
		}

		private boolean removeGivenMatch(String match) {
			Iterator<MatchAndReplace> it = matchAndReplaceList.iterator();
			while (it.hasNext()) {
				MatchAndReplace m = it.next();
				if (m.getMatch().equals(match)) {
					it.remove();
					return true;
				}
			}
			return false;
		}
	}

	static final class RepeatRequestFilterDialog extends JDialog {

		private static final long serialVersionUID = -5771536154913129631L;
		private String patternText = "";
		private String methodsText = "";

		RepeatRequestFilterDialog(Component parent, ConfigurationPanel configurationPanel,
				List<Msg> selectedMessages) {
			JPanel inputPanel = (JPanel) getContentPane();
			inputPanel.setLayout(new GridBagLayout());
			inputPanel.setBorder(new EmptyBorder(10, 10, 10, 10));
			GridBagConstraints c = new GridBagConstraints();
			c.fill = GridBagConstraints.HORIZONTAL;
			c.insets = new Insets(0, 5, 10, 0);
			c.gridx = 0;
			c.gridy = 0;
			c.gridwidth = 1;

			HintCheckBox uniqueRequestsCheckbox = new HintCheckBox("Filter Duplicates",
					"Duplicated Requests only repeated once. Unique identifier: METHOD + HOST + URL + PATH");
			inputPanel.add(uniqueRequestsCheckbox, c);
			inputPanel.add(Box.createRigidArea(new Dimension(0, 10)));

			HintCheckBox withResponseCheckbox = new HintCheckBox("With avalibale Responses",
					"The request will no be repeated ff the selected Message does not has a response.");
			c.gridy++;
			inputPanel.add(withResponseCheckbox, c);
			inputPanel.add(Box.createRigidArea(new Dimension(0, 10)));

			JLabel patternLabel = new JLabel("With specified Pattern:");
			c.insets = new Insets(0, 5, 5, 0);
			c.gridy++;
			inputPanel.add(patternLabel, c);
			PlaceholderTextField patternTextField = new PlaceholderTextField();
			patternTextField.setPlaceholder("Leave empty to apply no filter...");
			c.gridy++;
			c.insets = new Insets(0, 5, 20, 0);
			inputPanel.add(patternTextField, c);
			inputPanel.add(Box.createRigidArea(new Dimension(0, 10)));

			JLabel methodLabel = new JLabel("HTTP Method(s) (Comma seperated):");
			c.insets = new Insets(0, 5, 5, 0);
			c.gridy++;
			inputPanel.add(methodLabel, c);
			PlaceholderTextField methodTextField = new PlaceholderTextField(25);
			methodTextField.setPlaceholder("Leave empty to apply no filter...");
			c.insets = new Insets(0, 5, 20, 0);
			c.gridy++;
			inputPanel.add(methodTextField, c);
			inputPanel.add(Box.createRigidArea(new Dimension(0, 20)));

			JLabel contentTypeLabel = new JLabel("Response Content Type(s) (Comma seperated):");
			c.insets = new Insets(0, 5, 5, 0);
			c.gridy++;
			inputPanel.add(contentTypeLabel, c);
			PlaceholderTextField contentTypeTextField = new PlaceholderTextField(25);
			contentTypeTextField.setPlaceholder("(HTML, JSON) Leave empty to apply no filter...");
			c.insets = new Insets(0, 5, 20, 0);
			c.gridy++;
			inputPanel.add(contentTypeTextField, c);
			inputPanel.add(Box.createRigidArea(new Dimension(0, 20)));

			JButton repeatButton = new JButton("Repeat Requests (" + selectedMessages.size() + ")");
			c.gridy++;
			inputPanel.add(repeatButton, c);

			repeatButton.addActionListener(e -> {
				List<Msg> messages = getMessageToRepeat(selectedMessages, uniqueRequestsCheckbox.isSelected(),
						withResponseCheckbox.isSelected(), patternTextField.getText().trim(),
						methodTextField.getText(), contentTypeTextField.getText());
				GenericHelper.repeatRequests(messages, configurationPanel);
				dispose();
			});

			java.util.function.BiConsumer<String, String> updateIfChanged = (pattern, methods) -> {
				if (!pattern.equals(patternText) || !methods.equals(methodsText)) {
					patternText = pattern;
					methodsText = methods;
					updateRepeatButtonText(repeatButton, selectedMessages, uniqueRequestsCheckbox.isSelected(),
							withResponseCheckbox.isSelected(), pattern, methods, contentTypeTextField.getText());
				}
			};
			Runnable fullUpdate = () -> updateRepeatButtonText(repeatButton, selectedMessages,
					uniqueRequestsCheckbox.isSelected(), withResponseCheckbox.isSelected(),
					patternTextField.getText().trim(), methodTextField.getText(), contentTypeTextField.getText());
			uniqueRequestsCheckbox.addActionListener(e -> fullUpdate.run());
			withResponseCheckbox.addActionListener(e -> fullUpdate.run());
			patternTextField.addFocusListener(new FocusListener() {
				@Override
				public void focusLost(FocusEvent e) {
					updateIfChanged.accept(patternTextField.getText().trim(), methodTextField.getText());
				}

				@Override
				public void focusGained(FocusEvent e) {
				}
			});
			patternTextField.addActionListener(e -> fullUpdate.run());
			methodTextField.addFocusListener(new FocusListener() {
				@Override
				public void focusLost(FocusEvent e) {
					updateIfChanged.accept(patternTextField.getText().trim(), methodTextField.getText());
				}

				@Override
				public void focusGained(FocusEvent e) {
				}
			});
			methodTextField.addActionListener(e -> fullUpdate.run());
			contentTypeTextField.addFocusListener(new FocusListener() {
				@Override
				public void focusLost(FocusEvent e) {
					updateIfChanged.accept(patternTextField.getText().trim(), methodTextField.getText());
				}

				@Override
				public void focusGained(FocusEvent e) {
				}
			});
			contentTypeTextField.addActionListener(e -> fullUpdate.run());

			setDefaultCloseOperation(WindowConstants.DISPOSE_ON_CLOSE);
			setVisible(true);
			setTitle("Repeat Filter Options");
			pack();
			setLocationRelativeTo(parent);
		}

		private void updateRepeatButtonText(JButton repeatButton, List<Msg> sourceMessages, boolean onlyUnique,
				boolean onlyWithResponse, String pattern, String methods, String responseContentTypes) {
			int length = getMessageToRepeat(sourceMessages, onlyUnique, onlyWithResponse, pattern, methods,
					responseContentTypes).size();
			repeatButton.setText("Repeat Requests (" + length + ")");
		}

		private List<Msg> getMessageToRepeat(List<Msg> sourceMessages, boolean onlyUnique, boolean onlyWithResponse,
				String pattern, String methods, String responseContentTypes) {
			ArrayList<Msg> messages = new ArrayList<>();
			HashSet<String> uniqueRequests = new HashSet<>();
			for (Msg message : sourceMessages) {
				boolean doRepeat = true;
				if (onlyWithResponse && message.response == null) {
					doRepeat = false;
				}
				if (doRepeat && onlyUnique) {
					String key = message.service.host();
					if (message.request != null) {
						ReqInfo requestInfo = Http.analyzeRequest(message.request);
						key += requestInfo.getMethod() + requestInfo.getPath();
					}
					if (uniqueRequests.contains(key)) {
						doRepeat = false;
					} else {
						uniqueRequests.add(key);
					}
				}
				if (doRepeat && (!pattern.equals("") || !methods.equals(""))) {
					if (message.request != null) {
						String request = new String(message.request, StandardCharsets.ISO_8859_1);
						if (!pattern.equals("")) {
							if (!request.contains(pattern)) {
								doRepeat = false;
							}
						}
						if (!methods.equals("")) {
							String[] methodSplit = methods.split(",");
							boolean methodInList = false;
							for (String method : methodSplit) {
								if (request.startsWith(method.trim())) {
									methodInList = true;
									break;
								}
							}
							if (!methodInList) {
								doRepeat = false;
							}
						}
					}
				}
				if (doRepeat && !responseContentTypes.equals("")) {
					if (message.response == null) {
						doRepeat = false;
					} else {
						RespInfo responseInfo = Http.analyzeResponse(message.response);
						String stateMimeType = responseInfo.getStatedMimeType();
						String[] contentTypeSplit = responseContentTypes.split(",");
						boolean contentTypeInList = false;
						for (String contentType : contentTypeSplit) {
							if (stateMimeType.toLowerCase().equals(contentType.trim().toLowerCase())) {
								contentTypeInList = true;
								break;
							}
						}
						if (!contentTypeInList) {
							doRepeat = false;
						}
					}
				}
				if (doRepeat) {
					messages.add(message);
				}
			}
			return messages;
		}
	}

	static final class DataExporter {

		static final DataExporter getDataExporter() {
			return new DataExporter();
		}

		boolean createXML(File file, ArrayList<OriginalRequestResponse> originalRequestResponseList,
				ArrayList<Session> sessions, EnumSet<MainColumn> mainColumns, EnumSet<SessionColumn> sessionColumns,
				boolean doBase64Encode) {
			try {
				FileWriter writer = new FileWriter(file);
				writer.write("<?xml version=\"1.0\" encoding=\"UTF-8\"?><Content>");
				for (OriginalRequestResponse requestResponse : originalRequestResponseList) {
					writer.write("<Message>");
					Msg originalRequestResponse = requestResponse.getRequestResponse();
					StringBuffer row = new StringBuffer();
					ReqInfo originalRequestInfo = Http.analyzeRequest(originalRequestResponse.request);
					for (MainColumn column : mainColumns) {
						row.append("<" + column.getName().replace(" ", "_") + ">"
								+ setIntoCDATA(getCellValue(column, requestResponse.getId(), originalRequestInfo,
										originalRequestResponse, requestResponse.getComment()))
								+ "</" + column.getName().replace(" ", "_") + ">\n");
					}
					for (SessionColumn column : sessionColumns) {
						if (column != SessionColumn.BYPASS_STATUS) {
							String data;
							if ((column == SessionColumn.REQUEST || column == SessionColumn.RESPONSE)
									&& doBase64Encode) {
								data = Base64.getEncoder()
										.encodeToString(getCellValue(column, originalRequestResponse,
												Bypass.NA).getBytes(StandardCharsets.ISO_8859_1));
							} else {
								data = setIntoCDATA(
										getCellValue(column, originalRequestResponse, Bypass.NA));
							}
							row.append("<Original_" + column.getName().replace(" ", "_") + ">" + data
									+ "</Original_" + column.getName().replace(" ", "_") + ">\n");
						}
					}
					for (Session session : sessions) {
						AnalyzerRequestResponse sessionRequestResponse = session.getRequestResponseMap()
								.get(requestResponse.getId());
						for (SessionColumn column : sessionColumns) {
							String data;
							if ((column == SessionColumn.REQUEST || column == SessionColumn.RESPONSE)
									&& doBase64Encode) {
								data = Base64.getEncoder()
										.encodeToString(setIntoCDATA(getCellValue(column,
												sessionRequestResponse == null ? null
														: sessionRequestResponse.getRequestResponse(),
												sessionRequestResponse == null ? Bypass.NA
														: sessionRequestResponse.getStatus()))
														.getBytes(StandardCharsets.ISO_8859_1));
							} else {
								data = setIntoCDATA(
										getCellValue(column,
												sessionRequestResponse == null ? null
														: sessionRequestResponse.getRequestResponse(),
												sessionRequestResponse == null ? Bypass.NA
														: sessionRequestResponse.getStatus()));
							}
							row.append("<" + session.getName().replace(" ", "_") + "_"
									+ column.getName().replace(" ", "_") + ">" + data + "</"
									+ session.getName().replace(" ", "_") + "_"
									+ column.getName().replace(" ", "_") + ">\n");
						}
					}
					row.deleteCharAt(row.length() - 1);
					writer.write(row.toString());
					writer.write("</Message>\n");
				}
				writer.write("</Content>");
				writer.close();
			} catch (Exception e) {
				return false;
			}
			return true;
		}

		boolean createHTML(File file, ArrayList<OriginalRequestResponse> originalRequestResponseList,
				ArrayList<Session> sessions, EnumSet<MainColumn> mainColumns, EnumSet<SessionColumn> sessionColumns) {
			try {
				FileWriter writer = new FileWriter(file);
				writer.write("<html><style>\r\n"
						+ "table{table-layout:auto;width:100%;font-family: Arial, sans-serif;}\r\n"
						+ "th{padding-top:12px;padding-bottom:12px;text-align:left;background-color:#747272;color:white;}\r\n"
						+ "tr:nth-child(even){background-color:#f2f2f2;}td,th{border:1px solid #ddd;padding:8px;}\r\n"
						+ "div{max-width:600px;max-height:300px;overflow-y:auto;word-wrap:break-word;}\r\n"
						+ "</style><table><tr>");
				StringBuffer titleRow = new StringBuffer();
				for (MainColumn column : mainColumns) {
					titleRow.append("<th>" + encodeHTML(column.getName()) + "</th>");
				}
				for (SessionColumn column : sessionColumns) {
					if (column != SessionColumn.BYPASS_STATUS) {
						titleRow.append("<th>" + encodeHTML("Original " + column.getName()) + "</th>");
					}
				}
				for (Session session : sessions) {
					for (SessionColumn column : sessionColumns) {
						titleRow.append("<th>" + encodeHTML(session.getName() + " " + column.getName()) + "</th>");
					}
				}
				titleRow.deleteCharAt(titleRow.length() - 1);
				writer.write(titleRow.toString());
				writer.write("<tr>\n");

				for (OriginalRequestResponse requestResponse : originalRequestResponseList) {
					writer.write("<tr>");
					Msg originalRequestResponse = requestResponse.getRequestResponse();
					StringBuffer row = new StringBuffer();
					ReqInfo originalRequestInfo = originalRequestResponse == null
							|| originalRequestResponse.request == null ? null
									: Http.analyzeRequest(originalRequestResponse.request);
					for (MainColumn column : mainColumns) {
						row.append("<td><div>"
								+ encodeHTML(getCellValue(column, requestResponse.getId(), originalRequestInfo,
										originalRequestResponse, requestResponse.getComment()))
								+ "</div></td>");
					}
					for (SessionColumn column : sessionColumns) {
						if (column != SessionColumn.BYPASS_STATUS) {
							row.append("<td><div>"
									+ encodeHTML(getCellValue(column, originalRequestResponse, null)) + "</div></td>");
						}
					}
					for (Session session : sessions) {
						AnalyzerRequestResponse sessionRequestResponse = session.getRequestResponseMap()
								.get(requestResponse.getId());
						for (SessionColumn column : sessionColumns) {
							String startTag = "<td><div class='message'>";
							String cellValue = getCellValue(column,
									sessionRequestResponse == null ? null : sessionRequestResponse.getRequestResponse(),
									sessionRequestResponse == null ? Bypass.NA : sessionRequestResponse.getStatus());
							String endTag = "</div></td>";
							if (column == SessionColumn.BYPASS_STATUS) {
								if (cellValue.equals(Bypass.SAME.getName())) {
									startTag = "<td style='background-color: rgba(255, 0, 0, 0.3)'><div class='message'>";
								}
								if (cellValue.equals(Bypass.SIMILAR.getName())) {
									startTag = "<td style='background-color:rgba(255, 165, 0, 0.3)'><div class='message'>";
								}
								if (cellValue.equals(Bypass.DIFFERENT.getName())) {
									startTag = "<td style='background-color:rgba(0, 255, 0, 0.3)'><div class='message'>";
								}
							}
							row.append(startTag + encodeHTML(cellValue) + endTag);
						}
					}
					row.deleteCharAt(row.length() - 1);
					writer.write(row.toString());
					writer.write("</tr>\n");
				}
				writer.write(
						"</table><br>Generated by " + EXTENSION_NAME + " Version " + VERSION + " (Open Suite port)</html>");
				writer.close();
			} catch (Exception e) {
				return false;
			}
			return true;
		}

		private String encodeHTML(String text) {
			return text.replaceAll("<", "&lt;").replace("\n", "<br>");
		}

		private String setIntoCDATA(String text) {
			return "<![CDATA[" + text.replace("]]>", "]]><![CDATA[") + "]]>";
		}

		private String getCellValue(MainColumn column, Integer id, ReqInfo requestInfo, Msg requestResponse,
				String comment) {
			switch (column) {
			case ID:
				return String.valueOf(id);
			case METHOD:
				return requestInfo == null ? "" : requestInfo.getMethod();
			case COMMENT:
				return comment;
			case HOST:
				return requestResponse.service.host();
			case PATH:
				if (requestInfo == null) {
					return "";
				}
				if (requestInfo.getQuery() == null) {
					return requestInfo.getPath();
				} else {
					return requestInfo.getPath() + "?" + requestInfo.getQuery();
				}
			default:
				return null;
			}
		}

		private String getCellValue(SessionColumn column, Msg requestResponse, Bypass bypassStatus) {
			RespInfo responseInfo = null;
			if (requestResponse != null && requestResponse.response != null) {
				responseInfo = Http.analyzeResponse(requestResponse.response);
			}
			switch (column) {
			case BYPASS_STATUS:
				return bypassStatus.getName();
			case REQUEST:
				if (requestResponse != null && requestResponse.request != null) {
					return new String(requestResponse.request, StandardCharsets.ISO_8859_1);
				} else {
					return "";
				}
			case RESPONSE:
				if (requestResponse != null && requestResponse.response != null) {
					return new String(requestResponse.response, StandardCharsets.ISO_8859_1);
				} else {
					return "";
				}
			case STATUS_CODE:
				if (responseInfo != null) {
					return String.valueOf(responseInfo.getStatusCode());
				} else {
					return "-1";
				}
			case CONTENT_LENGTH:
				if (responseInfo != null && requestResponse.response != null) {
					return String.valueOf(requestResponse.response.length - responseInfo.getBodyOffset());
				} else {
					return "-1";
				}
			default:
				return null;
			}
		}

		enum MainColumn {
			ID("ID"), METHOD("Method"), HOST("Host"), PATH("Path"), COMMENT("Comment");

			final String name;

			MainColumn(String name) {
				this.name = name;
			}

			String getName() {
				return name;
			}
		}

		enum SessionColumn {
			BYPASS_STATUS("Bypass Status"), STATUS_CODE("Status Code"), CONTENT_LENGTH("Content Length"),
			REQUEST("Request"), RESPONSE("Response");

			final String name;

			SessionColumn(String name) {
				this.name = name;
			}

			String getName() {
				return name;
			}
		}
	}

	static final class DataExportDialog {

		DataExportDialog(CenterPanel centerPanel) {
			JPanel inputPanel = new JPanel();
			inputPanel.setLayout(new BoxLayout(inputPanel, BoxLayout.PAGE_AXIS));

			inputPanel.add(new JLabel("Choose the format of the export."));
			JRadioButton htmlReport = new JRadioButton("HTML Export", true);
			JRadioButton xmlReport = new JRadioButton("XML Export");
			ButtonGroup group = new ButtonGroup();
			group.add(htmlReport);
			group.add(xmlReport);
			inputPanel.add(htmlReport);
			inputPanel.add(xmlReport);
			JCheckBox doBase64Encode = new JCheckBox("Base64-encode requests and responses", true);
			doBase64Encode.setEnabled(false);
			htmlReport.addActionListener(e -> doBase64Encode.setEnabled(false));
			xmlReport.addActionListener(e -> doBase64Encode.setEnabled(true));
			inputPanel.add(doBase64Encode);
			inputPanel.add(new JLabel(" "));
			inputPanel.add(new JSeparator(JSeparator.HORIZONTAL));
			inputPanel.add(new JLabel(" "));

			inputPanel.add(new JLabel("Select Columns to include in export."));

			EnumSet<DataExporter.MainColumn> mainColumns = EnumSet.allOf(DataExporter.MainColumn.class);
			for (DataExporter.MainColumn mainColumn : DataExporter.MainColumn.values()) {
				JCheckBox checkBox = new JCheckBox(mainColumn.getName(), true);
				checkBox.addActionListener(e -> {
					if (checkBox.isSelected()) {
						mainColumns.add(mainColumn);
					} else {
						mainColumns.remove(mainColumn);
					}
				});
				inputPanel.add(checkBox);
			}
			EnumSet<DataExporter.SessionColumn> sessionColumns = EnumSet.allOf(DataExporter.SessionColumn.class);
			for (DataExporter.SessionColumn sessionColumn : DataExporter.SessionColumn.values()) {
				JCheckBox checkBox;
				if (sessionColumn == DataExporter.SessionColumn.REQUEST
						|| sessionColumn == DataExporter.SessionColumn.RESPONSE) {
					checkBox = new JCheckBox(sessionColumn.getName(), false);
					sessionColumns.remove(sessionColumn);
				} else {
					checkBox = new JCheckBox(sessionColumn.getName(), true);
				}
				checkBox.addActionListener(e -> {
					if (checkBox.isSelected()) {
						sessionColumns.add(sessionColumn);
					} else {
						sessionColumns.remove(sessionColumn);
					}
				});
				inputPanel.add(checkBox);
			}
			inputPanel.add(new JLabel(" "));

			int result = JOptionPane.showConfirmDialog(centerPanel, inputPanel, "Export Table Data",
					JOptionPane.OK_CANCEL_OPTION);
			if (result == JOptionPane.OK_OPTION) {
				JFileChooser chooser = new JFileChooser();
				if (htmlReport.isSelected()) {
					chooser.setSelectedFile(new File("Auth_Analyzer_Report.html"));
				} else {
					chooser.setSelectedFile(new File("Auth_Analyzer_Report.xml"));
				}
				int status = chooser.showSaveDialog(centerPanel);
				if (status == JFileChooser.APPROVE_OPTION) {
					File file = chooser.getSelectedFile();
					if (!file.getName().endsWith(".html") || !file.getName().endsWith(".xml")) {
						String newFileName;
						if (file.getName().lastIndexOf(".") != -1) {
							int index = file.getAbsolutePath().lastIndexOf(".");
							newFileName = file.getAbsolutePath().substring(0, index);
						} else {
							newFileName = file.getAbsolutePath();
						}
						if (htmlReport.isSelected()) {
							newFileName = newFileName + ".html";
						} else {
							newFileName = newFileName + ".xml";
						}
						file = new File(newFileName);
					}
					ArrayList<OriginalRequestResponse> filteredRequestResponseList = centerPanel
							.getFilteredRequestResponseList();
					boolean success = false;
					if (htmlReport.isSelected()) {
						success = DataExporter.getDataExporter().createHTML(file, filteredRequestResponseList,
								CONFIG.getSessions(), mainColumns, sessionColumns);
					} else {
						success = DataExporter.getDataExporter().createXML(file, filteredRequestResponseList,
								CONFIG.getSessions(), mainColumns, sessionColumns, doBase64Encode.isSelected());
					}
					if (success) {
						JOptionPane.showMessageDialog(centerPanel, "Successfully exported to\n" + file.getAbsolutePath());
					} else {
						JOptionPane.showMessageDialog(centerPanel, "Failed to export data");
					}
				}
			}
		}
	}

	static final class InfoDialog extends JDialog {

		private static final long serialVersionUID = -5052136850829972442L;

		InfoDialog(Component parent) {
			setTitle(EXTENSION_NAME + " - About");
			JPanel dialogPanel = (JPanel) getContentPane();
			dialogPanel.setBorder(new EmptyBorder(10, 50, 30, 50));
			dialogPanel.setLayout(new GridLayout(0, 1, 10, 10));

			JLabel title = new JLabel("<html><strong>Auth Analyzer</strong></html>");
			title.putClientProperty("html.disable", null);
			add(title);
			add(new JLabel("Version: " + VERSION));
			add(new JLabel("Developed by: Simon Reinhart"));
			add(new JLabel("Functional port for Open Suite"));
			add(new JSeparator());

			JButton helpButton = new JButton("Help");
			helpButton.addActionListener(e -> openWebsite(URL_GITHUB_README));
			add(helpButton);

			JButton issueButton = new JButton("Report an Issue");
			issueButton.addActionListener(e -> openWebsite(URL_GITHUB_ISSUE));
			add(issueButton);

			setDefaultCloseOperation(WindowConstants.DISPOSE_ON_CLOSE);
			setVisible(true);
			pack();
			setLocationRelativeTo(parent);
		}

		private void openWebsite(String url) {
			try {
				Desktop.getDesktop().browse(new URI(url));
			} catch (Exception e1) {
				JOptionPane.showMessageDialog(this, "Browser can not be opened.", "Error",
						JOptionPane.WARNING_MESSAGE);
			}
		}
	}

	static final class ExtensionMenu extends JMenu {

		private static final long serialVersionUID = 2230192165470056210L;

		ExtensionMenu() {
			super(EXTENSION_NAME);
			JMenuItem exportSetupMenuItem = new JMenuItem("Export Setup");
			exportSetupMenuItem.addActionListener(e -> INSTANCE.mainPanel.getConfigurationPanel().saveSetup());
			add(exportSetupMenuItem);
			JMenuItem importSetupMenuItem = new JMenuItem("Import Setup");
			importSetupMenuItem.addActionListener(e -> INSTANCE.mainPanel.getConfigurationPanel().loadSetup());
			add(importSetupMenuItem);
			addSeparator();
			JMenuItem settingsMenuItem = new JMenuItem("Settings");
			settingsMenuItem.addActionListener(e -> new SettingsDialog(settingsMenuItem));
			add(settingsMenuItem);
			addSeparator();
			JMenuItem aboutMenuItem = new JMenuItem("About");
			aboutMenuItem.addActionListener(e -> new InfoDialog(aboutMenuItem));
			add(aboutMenuItem);
		}
	}

	static final class ContextMenuController {

		private final ConfigurationPanel configurationPanel;
		private static final int MAX_CHAR_AMOUNT = 60;
		private static final int MIN_CHAR_AMOUNT_FROM = 10;
		private static final int MIN_CHAR_AMOUNT_TO = 1;
		private static final String[] DELIMITERS = { ";", "&", ",", "\"", "\n", ":" };

		ContextMenuController(ConfigurationPanel configurationPanel) {
			this.configurationPanel = configurationPanel;
		}

		List<ExtensionHooks.MenuItem> menuItems(ExtensionHooks.MenuContext invocation) {
			List<ExtensionHooks.MenuItem> menuItems = new ArrayList<>();
			List<Msg> selectedMessages = new ArrayList<>();
			if (invocation.selected() != null && !invocation.selected().isEmpty()) {
				for (LogEntry entry : invocation.selected()) {
					selectedMessages.add(Msg.ofEntry(entry));
				}
			}
			if (!selectedMessages.isEmpty()) {
				addRepeatRequestMenu(menuItems, selectedMessages);
				if (selectedMessages.size() > 1) {
					menuItems.add(new ExtensionHooks.MenuItem("Repeat Requests with Filter Options", () -> {
						java.awt.Component parent = GenericHelper.suiteFrame();
						new RepeatRequestFilterDialog(parent, configurationPanel, selectedMessages);
					}));
				}
				addAutoSetTokenMenu(menuItems, selectedMessages);
			}
			HttpMessage message = invocation.message();
			int[] selection = { invocation.selectionStart(), invocation.selectionEnd() };
			if (message != null && selection[0] != selection[1]) {
				byte[] bytes = message.raw();
				if (selection[0] >= 0 && selection[1] <= bytes.length) {
					String selectedText = new String(bytes, selection[0], selection[1] - selection[0],
							StandardCharsets.ISO_8859_1);
					if (message.isRequest()) {
						if (isHeader(selectedText)) {
							addHeaderMenu(menuItems, selectedText);
						} else {
							addTokenNameMenu(menuItems, selectedText);
							addTokenStaticValueMenu(menuItems, selectedText);
						}
					} else {
						addTokenNameMenu(menuItems, selectedText);
						addTokenExtractFieldNameMenu(menuItems, selectedText);
						addTokenStaticValueMenu(menuItems, selectedText);
						addTokenFromToExtractMenu(menuItems, selectedText, selection, bytes);
					}
				}
			}
			return menuItems;
		}

		private boolean isHeader(String selectedText) {
			String[] selectedTextLines = selectedText.replace("\r", "").split("\n");
			for (String line : selectedTextLines) {
				if (line.split(":").length < 2) {
					return false;
				}
			}
			return true;
		}

		private void addRepeatRequestMenu(List<ExtensionHooks.MenuItem> menuItems, List<Msg> selectedMessages) {
			String label;
			if (selectedMessages.size() == 1) {
				label = "Repeat Request (1)";
			} else {
				label = "Repeat All Requests (" + selectedMessages.size() + ")";
			}
			menuItems.add(new ExtensionHooks.MenuItem(label,
					() -> GenericHelper.repeatRequests(selectedMessages, configurationPanel)));
		}

		private void addAutoSetTokenMenu(List<ExtensionHooks.MenuItem> menuItems, List<Msg> selectedMessages) {
			for (String sessionName : configurationPanel.getSessionNames()) {
				menuItems.add(new ExtensionHooks.MenuItem("Set Parameters Automatically \u25B8 Session: " + sessionName,
						() -> {
							ArrayList<Token> tokens = ExtractionHelper.extractTokensFromMessages(selectedMessages);
							for (Token token : tokens) {
								configurationPanel.getSessionPanelByName(sessionName).addToken(token);
							}
							configurationPanel.setSelectedSession(sessionName);
							GenericHelper.animateExtensionTab(INSTANCE.mainPanel);
						}));
			}
			final String newSessionName = getNewSessionName();
			menuItems.add(new ExtensionHooks.MenuItem("Set Parameters Automatically \u25B8 Create New Session", () -> {
				SessionPanel sessionPanel = configurationPanel.createSession(newSessionName, "");
				ArrayList<Token> tokens = ExtractionHelper.extractTokensFromMessages(selectedMessages);
				for (Token token : tokens) {
					sessionPanel.addToken(token);
				}
				GenericHelper.animateExtensionTab(INSTANCE.mainPanel);
			}));
		}

		private void addHeaderMenu(List<ExtensionHooks.MenuItem> menuItems, String selectedText) {
			for (String sessionName : configurationPanel.getSessionNames()) {
				menuItems.add(new ExtensionHooks.MenuItem("Set Header \u25B8 Session: " + sessionName, () -> {
					configurationPanel.getSessionPanelByName(sessionName).setHeadersToReplaceText(selectedText);
					configurationPanel.setSelectedSession(sessionName);
					GenericHelper.animateExtensionTab(INSTANCE.mainPanel);
				}));
			}
			final String newSessionName = getNewSessionName();
			menuItems.add(new ExtensionHooks.MenuItem("Set Header \u25B8 Create New Session", () -> {
				configurationPanel.createSession(newSessionName, selectedText);
				GenericHelper.animateExtensionTab(INSTANCE.mainPanel);
			}));

			if (configurationPanel.getSessionNames().size() > 0) {
				for (String sessionName : configurationPanel.getSessionNames()) {
					menuItems.add(new ExtensionHooks.MenuItem("Append Header \u25B8 Session: " + sessionName, () -> {
						configurationPanel.getSessionPanelByName(sessionName).appendHeadersToReplaceText(selectedText);
						configurationPanel.setSelectedSession(sessionName);
						GenericHelper.animateExtensionTab(INSTANCE.mainPanel);
					}));
				}
			}
		}

		private void addTokenNameMenu(List<ExtensionHooks.MenuItem> menuItems, String selectedText) {
			for (String sessionName : configurationPanel.getSessionNames()) {
				for (TokenPanel tokenPanel : configurationPanel.getSessionPanelByName(sessionName)
						.getTokenPanelList()) {
					menuItems.add(new ExtensionHooks.MenuItem(
							"Set as Parameter Name \u25B8 Session: " + sessionName + " \u25B8 Parameter: "
									+ tokenPanel.getTokenName(),
							() -> {
								tokenPanel.setTokenName(selectedText);
								configurationPanel.setSelectedSession(sessionName);
								GenericHelper.animateExtensionTab(INSTANCE.mainPanel);
							}));
				}
				menuItems.add(new ExtensionHooks.MenuItem(
						"Set as Parameter Name \u25B8 Session: " + sessionName + " \u25B8 Create New Parameter",
						() -> {
							configurationPanel.getSessionPanelByName(sessionName).addToken(selectedText);
							configurationPanel.setSelectedSession(sessionName);
							GenericHelper.animateExtensionTab(INSTANCE.mainPanel);
						}));
			}
			final String newSessionName = getNewSessionName();
			menuItems.add(new ExtensionHooks.MenuItem(
					"Set as Parameter Name \u25B8 Create New Session \u25B8 Create New Parameter", () -> {
						SessionPanel sessionPanel = configurationPanel.createSession(newSessionName, "");
						if (sessionPanel != null) {
							sessionPanel.addToken(selectedText);
							GenericHelper.animateExtensionTab(INSTANCE.mainPanel);
						}
					}));
		}

		private void addTokenStaticValueMenu(List<ExtensionHooks.MenuItem> menuItems, String selectedText) {
			for (String sessionName : configurationPanel.getSessionNames()) {
				for (TokenPanel tokenPanel : configurationPanel.getSessionPanelByName(sessionName)
						.getTokenPanelList()) {
					menuItems.add(new ExtensionHooks.MenuItem(
							"Set as Static Parameter Value \u25B8 Session: " + sessionName + " \u25B8 Token: "
									+ tokenPanel.getTokenName(),
							() -> {
								tokenPanel.setStaticTokenValue(selectedText);
								configurationPanel.setSelectedSession(sessionName);
								GenericHelper.animateExtensionTab(INSTANCE.mainPanel);
							}));
				}
			}
		}

		private void addTokenExtractFieldNameMenu(List<ExtensionHooks.MenuItem> menuItems, String selectedText) {
			for (String sessionName : configurationPanel.getSessionNames()) {
				for (TokenPanel tokenPanel : configurationPanel.getSessionPanelByName(sessionName)
						.getTokenPanelList()) {
					menuItems.add(new ExtensionHooks.MenuItem(
							"Set as Extract Field Name \u25B8 Session: " + sessionName + " \u25B8 Parameter: "
									+ tokenPanel.getTokenName(),
							() -> {
								tokenPanel.setAutoExtractFieldName(selectedText);
								configurationPanel.setSelectedSession(sessionName);
								GenericHelper.animateExtensionTab(INSTANCE.mainPanel);
							}));
				}
			}
		}

		private void addTokenFromToExtractMenu(List<ExtensionHooks.MenuItem> menuItems, String selectedText,
				int[] selection, byte[] response) {
			if (selectedText.split("\n").length == 1) {
				for (String sessionName : configurationPanel.getSessionNames()) {
					for (TokenPanel tokenPanel : configurationPanel.getSessionPanelByName(sessionName)
							.getTokenPanelList()) {
						menuItems.add(new ExtensionHooks.MenuItem(
								"Set as From-To Extract \u25B8 Session: " + sessionName + " \u25B8 Parameter: "
										+ tokenPanel.getTokenName(),
								() -> {
									String responseAsString = new String(response, StandardCharsets.ISO_8859_1);
									tokenPanel.setFromToString(getFromString(responseAsString, selection[0]),
											getToString(responseAsString, selection[1]));
									configurationPanel.setSelectedSession(sessionName);
									GenericHelper.animateExtensionTab(INSTANCE.mainPanel);
								}));
					}
				}
			}
		}

		private String getNewSessionName() {
			int index = 1;
			String newSessionName = "Session " + index;
			while (configurationPanel.getSessionNames().contains(newSessionName)) {
				index++;
				newSessionName = "Session " + index;
			}
			return newSessionName;
		}

		private String getFromString(String text, int fromOffset) {
			int startPoint = fromOffset - MAX_CHAR_AMOUNT;
			String fromTextMax;
			if (startPoint >= 0) {
				fromTextMax = text.substring(startPoint, fromOffset);
			} else {
				fromTextMax = text.substring(0, fromOffset);
			}
			String[] fromTextMaxLFSplit = fromTextMax.replace("\r", "").split("\n");
			if (fromTextMaxLFSplit.length > 1) {
				fromTextMax = fromTextMaxLFSplit[fromTextMaxLFSplit.length - 1];
			}
			if (fromTextMax.length() <= MIN_CHAR_AMOUNT_FROM) {
				return fromTextMax;
			}
			String fromTextCut = fromTextMax;
			for (String delimiter : DELIMITERS) {
				String[] split = fromTextMax.split(delimiter);
				if (split.length > 1) {
					String tmp = split[split.length - 1];
					if (tmp.length() < fromTextCut.length() && tmp.length() >= MIN_CHAR_AMOUNT_FROM) {
						fromTextCut = tmp;
					}
				}
			}
			String regex = "^\\s+";
			return fromTextCut.replaceAll(regex, "");
		}

		private String getToString(String text, int toOffset) {
			int endPoint = toOffset + MAX_CHAR_AMOUNT;
			String toTextMax;
			if (endPoint <= text.length()) {
				toTextMax = text.substring(toOffset, toOffset + MAX_CHAR_AMOUNT);
			} else {
				toTextMax = text.substring(toOffset, text.length());
			}
			String[] toTextMaxLFSplit = toTextMax.replace("\r", "").split("\n");
			if (toTextMaxLFSplit.length > 1) {
				toTextMax = toTextMaxLFSplit[0];
			}
			if (toTextMax.replace("\r", "").startsWith("\n")) {
				return "";
			}
			String toTextCut = toTextMax;
			for (String delimiter : DELIMITERS) {
				String[] split = toTextMax.split(delimiter);
				if (split.length > 1) {
					String tmp = split[0] + delimiter;
					if (tmp.length() < toTextCut.length() && tmp.length() >= MIN_CHAR_AMOUNT_TO) {
						toTextCut = tmp;
					}
				}
			}
			return toTextCut;
		}
	}
}
