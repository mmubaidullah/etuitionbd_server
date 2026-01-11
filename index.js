const express = require("express");
const cors = require("cors");
require("dotenv").config();
const app = express();
const port = process.env.PORT || 3000;
const jwt = require("jsonwebtoken");
const stripe = require("stripe")(process.env.STRIPE_SECRET_KEY);

// Enhanced CORS configuration
app.use(cors({
  origin: process.env.CLIENT_URL || "*",
  credentials: true,
  methods: ["GET", "POST", "PUT", "DELETE", "OPTIONS"],
  allowedHeaders: ["Content-Type", "Authorization"]
}));

// Body parser with size limit
app.use(express.json({ limit: "10mb" }));
app.use(express.urlencoded({ extended: true, limit: "10mb" }));

// Security Headers Middleware
app.use((req, res, next) => {
  res.setHeader("X-Content-Type-Options", "nosniff");
  res.setHeader("X-Frame-Options", "DENY");
  res.setHeader("X-XSS-Protection", "1; mode=block");
  next();
});

// Request logging middleware (production-friendly)
app.use((req, res, next) => {
  if (process.env.NODE_ENV !== "production") {
    console.log(`${new Date().toISOString()} - ${req.method} ${req.path}`);
  }
  next();
});

// const serviceAccount = require("./firebase-admin-key.json");

const decoded = Buffer.from(process.env.FB_SERVICE_KEY, "base64").toString(
  "utf8"
);
const serviceAccount = JSON.parse(decoded);

const admin = require("firebase-admin");
admin.initializeApp({
  credential: admin.credential.cert(serviceAccount),
});

const { MongoClient, ServerApiVersion, ObjectId } = require("mongodb");
const uri = `mongodb+srv://${process.env.DB_USER}:${process.env.DB_PASS}@cluster0.n1ywsso.mongodb.net/?appName=Cluster0`;

const client = new MongoClient(uri, {
  serverApi: {
    version: ServerApiVersion.v1,
    strict: true,
    deprecationErrors: true,
  },
});

// Utility Functions
const isValidObjectId = (id) => {
  return ObjectId.isValid(id) && String(new ObjectId(id)) === id;
};

const isValidEmail = (email) => {
  const emailRegex = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
  return emailRegex.test(email);
};

// Error Handler Middleware
const errorHandler = (err, req, res, next) => {
  console.error("Error:", err);
  
  if (err.name === "ValidationError") {
    return res.status(400).json({ 
      success: false, 
      message: "Validation error", 
      error: err.message 
    });
  }
  
  if (err.name === "MongoServerError" && err.code === 11000) {
    return res.status(409).json({ 
      success: false, 
      message: "Duplicate entry found" 
    });
  }
  
  res.status(500).json({ 
    success: false, 
    message: "Internal server error",
    error: process.env.NODE_ENV === "development" ? err.message : undefined
  });
};

//Middleware
//Verify JWT Token
const verifyJWTToken = (req, res, next) => {
  try {
    const authorization = req.headers.authorization;
    if (!authorization) {
      return res.status(401).json({ 
        success: false,
        message: "Unauthorized Access - No token provided" 
      });
    }
    
    const token = authorization.split(" ")[1];
    if (!token) {
      return res.status(401).json({ 
        success: false,
        message: "Unauthorized Access - Invalid token format" 
      });
    }

    jwt.verify(token, process.env.JWT_SECRET, (err, decoded) => {
      if (err) {
        return res.status(401).json({ 
          success: false,
          message: "Unauthorized Access - Invalid or expired token" 
        });
      }
      req.user = decoded;
      next();
    });
  } catch (error) {
    return res.status(401).json({ 
      success: false,
      message: "Unauthorized Access" 
    });
  }
};

async function run() {
  try {
    // Connect the client to the server	(optional starting in v4.7)
    //await client.connect();

    //dataBase, Collection
    const dataBase = client.db("eTuition");
    const userCollection = dataBase.collection("Users");
    const tuitionPostCollection = dataBase.collection("Tuition_Post");
    const tutorApplicationCollection = dataBase.collection(
      "Tutor_Application_Post"
    );
    const paymentHistory = dataBase.collection("Payment_History");

    //JWT API's
    app.post("/getToken", (req, res) => {
      const user = req.body;

      if (!user || !user.email) {
        return res.status(400).send({ message: "Invalid user data" });
      }
      const token = jwt.sign({ email: user.email }, process.env.JWT_SECRET, {
        expiresIn: "1h",
      });
      res.send({ token: token });
    });

    // Role Based Middleware
    //Admin
    const verifyADMIN = async (req, res, next) => {
      try {
        const email = req.user?.email;
        if (!email) {
          return res.status(401).json({
            success: false,
            message: "Unauthorized - No email found in token"
          });
        }

        const user = await userCollection.findOne({ email: email.toLowerCase() });
        if (!user) {
          return res.status(404).json({
            success: false,
            message: "User not found"
          });
        }

        if (user.role !== "admin") {
          return res.status(403).json({
            success: false,
            message: "Forbidden - Admin access required"
          });
        }

        req.userRole = user.role;
        next();
      } catch (error) {
        return res.status(500).json({
          success: false,
          message: "Error verifying admin access"
        });
      }
    };

    //Student
    const verifyStudent = async (req, res, next) => {
      try {
        const email = req.user?.email;
        if (!email) {
          return res.status(401).json({
            success: false,
            message: "Unauthorized - No email found in token"
          });
        }

        const user = await userCollection.findOne({ email: email.toLowerCase() });
        if (!user) {
          return res.status(404).json({
            success: false,
            message: "User not found"
          });
        }

        if (user.role !== "student") {
          return res.status(403).json({
            success: false,
            message: "Forbidden - Student access required"
          });
        }

        req.userRole = user.role;
        next();
      } catch (error) {
        return res.status(500).json({
          success: false,
          message: "Error verifying student access"
        });
      }
    };

    //Tutor
    const verifyTutor = async (req, res, next) => {
      try {
        const email = req.user?.email;
        if (!email) {
          return res.status(401).json({
            success: false,
            message: "Unauthorized - No email found in token"
          });
        }

        const user = await userCollection.findOne({ email: email.toLowerCase() });
        if (!user) {
          return res.status(404).json({
            success: false,
            message: "User not found"
          });
        }

        if (user.role !== "tutor") {
          return res.status(403).json({
            success: false,
            message: "Forbidden - Tutor access required"
          });
        }

        req.userRole = user.role;
        next();
      } catch (error) {
        return res.status(500).json({
          success: false,
          message: "Error verifying tutor access"
        });
      }
    };

    // ------------\\
    //Add Users
    app.post("/users", async (req, res) => {
      try {
        const user = req.body;
        const email = user?.email?.toLowerCase().trim();

        // Validation
        if (!email || !isValidEmail(email)) {
          return res.status(400).json({
            success: false,
            message: "Valid email is required"
          });
        }

        if (!user.name || user.name.trim().length < 2) {
          return res.status(400).json({
            success: false,
            message: "Name must be at least 2 characters long"
          });
        }

        if (!user.role || !["student", "tutor", "admin"].includes(user.role)) {
          return res.status(400).json({
            success: false,
            message: "Valid role is required (student, tutor, or admin)"
          });
        }

        const existUser = await userCollection.findOne({ email });
        if (existUser) {
          return res.status(409).json({
            success: false,
            message: "User already exists"
          });
        }

        // Normalize email
        user.email = email;
        user.createdAt = new Date();
        user.updatedAt = new Date();

        const result = await userCollection.insertOne(user);
        res.status(201).json({
          success: true,
          message: "User created successfully",
          result: {
            insertedId: result.insertedId
          }
        });
      } catch (error) {
        console.error("Error creating user:", error);
        res.status(500).json({
          success: false,
          message: "Error creating user"
        });
      }
    });

    //Get user role
    app.get("/users/role/:email", verifyJWTToken, async (req, res) => {
      const email = req.params.email;

      const user = await userCollection.findOne({
        email: email.toLowerCase() || email.toUpperCase(),
      });

      if (!user) {
        return res.status(404).send({ message: "User not found" });
      }

      res.send({ role: user.role });
    });

    //Get User's Info by email
    app.get("/users/:email", verifyJWTToken, async (req, res) => {
      const email = req.params.email;
      console.log("email", email);
      const result = await userCollection.findOne({
        email: email.toLowerCase() || email.toUpperCase(),
      });
      if (!result) {
        return res.status(404).send({ message: "No result found" });
      }

      res.send({ result });
    });

    //Update User's Info (for-Users) working
    app.put("/users/:id", verifyJWTToken, async (req, res) => {
      const id = req.params.id;

      const updatedData = JSON.parse(
        JSON.stringify({
          name: req.body.name,
          Image_URL: req.body.Image_URL,
          phoneNumber: req.body.phoneNumber,
        })
      );

      const result = await userCollection.findOneAndUpdate(
        { _id: new ObjectId(id) },
        { $set: updatedData },
        { returnDocument: "after" }
      );

      return res.send({
        success: true,
        message: "Profile updated successfully",
        updatedInfo: result.value,
      });
    });

    //Get all tuitions
    app.get("/allTuitions", async (req, res) => {
      try {
        const {
          grade,
          subject,
          location,
          limit = 20,
          skip = 0,
          sort = "date_desc",
          search = "",
        } = req.query;

        // Validate and sanitize inputs
        const limitNum = Math.min(Number(limit) || 20, 100); // Max 100 items
        const skipNum = Math.max(Number(skip) || 0, 0);

        //Sort
        let sortQuery = {};
        const validSorts = ["budget_desc", "budget_asc", "date_desc", "date_asc"];
        const sortType = validSorts.includes(sort) ? sort : "date_desc";

        if (sortType === "budget_desc") {
          sortQuery = { Budget: -1 };
        } else if (sortType === "budget_asc") {
          sortQuery = { Budget: 1 };
        } else if (sortType === "date_desc") {
          sortQuery = { Date: -1 };
        } else {
          sortQuery = { Date: 1 };
        }

        //Filter
        const filterQuery = {
          Status: "Approved"
        };

        // Search across multiple fields
        if (search && search.trim()) {
          filterQuery.$or = [
            { Class: { $regex: search.trim(), $options: "i" } },
            { Location: { $regex: search.trim(), $options: "i" } },
            { Subjects: { $regex: search.trim(), $options: "i" } },
            { Description: { $regex: search.trim(), $options: "i" } }
          ];
        }

        if (grade) {
          filterQuery.Class = grade;
        }

        if (subject) {
          filterQuery.Subjects = { $regex: subject.trim(), $options: "i" };
        }

        if (location) {
          filterQuery.Location = { $regex: location.trim(), $options: "i" };
        }

        const [result, count] = await Promise.all([
          tuitionPostCollection
            .find(filterQuery)
            .sort(sortQuery)
            .limit(limitNum)
            .skip(skipNum)
            .toArray(),
          tuitionPostCollection.countDocuments(filterQuery)
        ]);

        res.json({
          success: true,
          result,
          total: count,
          limit: limitNum,
          skip: skipNum,
          hasMore: skipNum + limitNum < count
        });
      } catch (error) {
        console.error("Error fetching tuitions:", error);
        res.status(500).json({
          success: false,
          message: "Error fetching tuitions"
        });
      }
    });

    //Get a specific tuition by ID
    app.get("/allTuitions/:id", async (req, res) => {
      try {
        const { id } = req.params;
        
        if (!isValidObjectId(id)) {
          return res.status(400).json({
            success: false,
            message: "Invalid tuition ID format"
          });
        }

        const result = await tuitionPostCollection.findOne({
          _id: new ObjectId(id),
        });

        if (!result) {
          return res.status(404).json({
            success: false,
            message: "Tuition not found"
          });
        }

        res.json({
          success: true,
          result,
        });
      } catch (error) {
        console.error("Error fetching tuition:", error);
        res.status(500).json({
          success: false,
          message: "Error fetching tuition"
        });
      }
    });

    //All-Tutor
    app.get("/allTutorPost/:role", async (req, res) => {
      const role = req.params;
      //console.log("role:", role)
      const result = await userCollection.find(role).toArray();
      res.send(result);
    });

    //Dynamic-Tuition Post
    app.get("/dynamicTuitionPost", async (req, res) => {
      const result = await tuitionPostCollection
        .find({ Status: "Approved" })
        .limit(6)
        .sort({ Date: -1 })
        .toArray();
      res.send(result);
    });

    //Dynamic-Tutor
    app.get("/dynamicTutorPost/:role", async (req, res) => {
      const role = req.params;
      console.log("role:", role);
      const result = await userCollection.find(role).limit(6).toArray();
      res.send(result);
    });

    //-----Admin Functionalities Start-----//
    //Get all User's info
    app.get("/allUsers", verifyJWTToken, verifyADMIN, async (req, res) => {
      const result = await userCollection.find().toArray();

      res.send(result);
    });

    //Get all Tuition-Post info
    app.get(
      "/allTuitionPost",
      verifyJWTToken,
      verifyADMIN,
      async (req, res) => {
        const result = await tuitionPostCollection.find().toArray();

        res.send(result);
      }
    );

    //Get all Payment info
    app.get(
      "/allPaymentInfo",
      verifyJWTToken,
      verifyADMIN,
      async (req, res) => {
        const result = await paymentHistory.find().toArray();

        res.send(result);
      }
    );

    //Update Tuition Post Status
    app.put(
      "/postStatusUpdate/:id",
      verifyJWTToken,
      verifyADMIN,
      async (req, res) => {
        const id = req.params.id;

        const result = await tuitionPostCollection.findOneAndUpdate(
          { _id: new ObjectId(id) },
          { $set: req.body },
          { returnDocument: "after" }
        );

        return res.send({
          success: true,
          message: "Status updated successfully",
          updatedInfo: result.value,
        });
      }
    );

    //Update User's Info (for-Admin)
    app.put(
      "/updateUsers/:id",
      verifyJWTToken,
      verifyADMIN,
      async (req, res) => {
        const id = req.params.id;

        const updatedData = {
          name: req.body.name,
          role: req.body.role,
          Image_URL: req.body.Image_URL,
          phoneNumber: req.body.phoneNumber,
        };

        console.log(updatedData);

        const result = await userCollection.findOneAndUpdate(
          { _id: new ObjectId(id) },
          { $set: updatedData },
          { returnDocument: "after" }
        );

        console.log("result:", result);

        return res.send({
          success: true,
          message: "Profile updated successfully",
          updatedInfo: result,
        });
      }
    );

    //Delete User from the Database
    app.delete(
      "/allUsers/:id",
      verifyJWTToken,
      verifyADMIN,
      async (req, res) => {
        const { id } = req.params;
        const objectId = new ObjectId(id);

        const result = await userCollection.deleteOne({ _id: objectId });

        res.send({
          success: true,
          result,
        });
      }
    );
    //-----Admin Functionalities End-----//

    //-----Student Functionalities Start-----//
    //Get My Tuitions
    app.get(
      "/tuitions/:email",
      verifyJWTToken,
      verifyStudent,
      async (req, res) => {
        const email = req.params.email;
        console.log("email", email);
        const result = await tuitionPostCollection
          .find({
            Email: email.toLowerCase() || email.toUpperCase(),
            Status: "Approved",
          })
          .toArray();

        res.send({ result });
      }
    );

    //Post New Tuition
    app.post(
      "/tuitionPost",
      verifyJWTToken,
      verifyStudent,
      async (req, res) => {
        const data = req.body;
        const result = await tuitionPostCollection.insertOne(data);

        res.send({
          success: true,
          result,
        });
      }
    );

    // Update My-Tuitions Info by ID problem
    app.put(
      "/tuitionPost/:id",
      verifyJWTToken,
      verifyStudent,
      async (req, res) => {
        const id = req.params.id;

        const updatedData = JSON.parse(
          JSON.stringify({
            Class: req.body.Class,
            Subjects: req.body.Subjects,
            Budget: req.body.Budget,
            Location: req.body.Location,
          })
        );

        const result = await tuitionPostCollection.findOneAndUpdate(
          { _id: new ObjectId(id) },
          { $set: updatedData },
          { returnDocument: "after" }
        );

        return res.send({
          success: true,
          message: "Tuition info updated successfully",
          updatedInfo: result.value,
        });
      }
    );

    //Delete Tuition Post
    app.delete(
      "/tuitionPost/:id",
      verifyJWTToken,
      verifyStudent,
      async (req, res) => {
        const { id } = req.params;
        const objectId = new ObjectId(id);

        const result = await tuitionPostCollection.deleteOne({ _id: objectId });

        res.send({
          success: true,
          result,
        });
      }
    );

    //Get Tutor's Application for my Tuition Post
    app.get(
      "/tuitionApplication/:email",
      verifyJWTToken,
      verifyStudent,
      async (req, res) => {
        const email = req.params.email;
        console.log("email", email);
        const result = await tutorApplicationCollection
          .find({ studentEmail: email.toLowerCase() || email.toUpperCase() })
          .toArray();

        res.send({ result });
      }
    );

    //Payment API
    app.post("/create-checkout-session", async (req, res) => {
      const paymentInfo = req.body;
      console.log(paymentInfo);
      const session = await stripe.checkout.sessions.create({
        line_items: [
          {
            price_data: {
              currency: "USD",
              product_data: {
                name: "Tuition-Fee",
              },
              unit_amount: paymentInfo?.tutorSalary * 100,
            },
            quantity: 1,
          },
        ],
        mode: "payment",
        customer_email: paymentInfo?.studentEmail,
        metadata: {
          studentEmail: paymentInfo?.studentEmail,
          studentClass: paymentInfo?.studentClass,
          studentID: paymentInfo?.studentID,
          tutorID: paymentInfo?.tutorID,
          tutorEmail: paymentInfo?.tutorEmail,
        },
        success_url: `${process.env.SITE_DOMAIN}/dashboard/paymentSuccess?session_id={CHECKOUT_SESSION_ID}`,
        cancel_url: `${process.env.SITE_DOMAIN}/dashboard/appliedTutors`,
      });
      res.send({ url: session.url });
    });

    app.put("/paymentSuccess", async (req, res) => {
      const sessionID = req.query.session_id;
      const Session = await stripe.checkout.sessions.retrieve(sessionID);

      const transactionID = Session.payment_intent;
      const filter = { transactionID: transactionID };

      const transactionIDExist = await paymentHistory.findOne(filter);

      if (transactionIDExist) {
        return res.send({
          message: "Payment history already exist.",
          transactionID,
        });
      }

      if (Session.payment_status === "paid") {
        const id = Session.metadata.tutorID;
        const filter = { _id: new ObjectId(id) };
        const updateStatus = {
          $set: {
            Status: "Approved",
          },
        };
        const result = await tutorApplicationCollection.updateOne(
          filter,
          updateStatus
        );
      }

      const paymentInfo = {
        Amount: Session.amount_total / 100,
        transactionID: transactionID,
        paymentStatus: Session.payment_status,
        studentID: Session.metadata.studentID,
        studentClass: Session.metadata.studentClass,
        studentEmail: Session.metadata.studentEmail,
        tutorID: Session.metadata.tutorID,
        tutorEmail: Session.metadata.tutorEmail,
        paidTime: new Date(),
      };

      if (Session.payment_status === "paid") {
        const payResult = await paymentHistory.insertOne(paymentInfo);
        res.send({ success: true, payResult });
      }

      res.send({ message: "Payment failed" });
    });

    //Reject a Tutor API working
    app.put(
      "/statusUpdate/:id",
      verifyJWTToken,
      verifyStudent,
      async (req, res) => {
        const id = req.params.id;

        const result = await tutorApplicationCollection.findOneAndUpdate(
          { _id: new ObjectId(id) },
          { $set: req.body },
          { returnDocument: "after" }
        );

        return res.send({
          success: true,
          message: "Status updated successfully",
          updatedInfo: result.value,
        });
      }
    );

    //Student Payment History API
    app.get(
      "/studentPayment/:email",
      verifyJWTToken,
      verifyStudent,
      async (req, res) => {
        const email = req.params.email;
        console.log("email", email);
        const result = await paymentHistory
          .find({ studentEmail: email.toLowerCase() || email.toUpperCase() })
          .toArray();

        res.send({ result });
      }
    );
    //-----Student Functionalities End-----//

    //-----Tutor Functionalities Start-----//
    //Get My Tuitions
    app.get(
      "/tutorApplication/:email",
      verifyJWTToken,
      verifyTutor,
      async (req, res) => {
        const email = req.params.email;
        console.log("email", email);
        const result = await tutorApplicationCollection
          .find({ Email: email.toLowerCase() || email.toUpperCase() })
          .toArray();

        res.send({ result });
      }
    );

    //Apply for tuition
    // app.post(
    //   "/tutorApplication",
    //   verifyJWTToken,
    //   verifyTutor,
    //   async (req, res) => {
    //     const data = req.body;
    //     const result = await tutorApplicationCollection.insertOne(data);

    //     res.send({
    //       success: true,
    //       result,
    //     });
    //   }
    // );
    // Apply for tuition
    app.post(
      "/tutorApplication",
      verifyJWTToken,
      verifyTutor,
      async (req, res) => {
        const data = req.body;

        const tutorData = {
          ...data,
          tutorID: data._id || data.tutorID, 
          Status: "Pending",
          appliedTime: new Date(),
        };

        const result = await tutorApplicationCollection.insertOne(tutorData);

        res.send({ success: true, result });
      }
    );

    // Get user by ID (for TutorDetails)
    app.get("/userById/:id", async (req, res) => {
      const id = req.params.id;
      try {
        const user = await userCollection.findOne({ _id: new ObjectId(id) });
        if (!user) return res.status(404).send({ message: "Tutor not found" });
        res.send({ success: true, user });
      } catch (err) {
        res.status(500).send({ message: err.message });
      }
    });

    // Update My-Application Info by ID
    app.put(
      "/tutorApplication/:id",
      verifyJWTToken,
      verifyTutor,
      async (req, res) => {
        const id = req.params.id;

        const updatedData = JSON.parse(
          JSON.stringify({
            Qualification: req.body.Qualification,
            Experience: req.body.Experience,
            Expected_Salary: req.body.Expected_Salary,
          })
        );

        const result = await tutorApplicationCollection.findOneAndUpdate(
          { _id: new ObjectId(id) },
          { $set: updatedData },
          { returnDocument: "after" }
        );

        return res.send({
          success: true,
          message: "Your Application info updated successfully",
          updatedInfo: result.value,
        });
      }
    );

    //Delete My Application
    app.delete(
      "/tutorApplication/:id",
      verifyJWTToken,
      verifyTutor,
      async (req, res) => {
        const { id } = req.params;
        const objectId = new ObjectId(id);

        const result = await tutorApplicationCollection.deleteOne({
          _id: objectId,
        });

        res.send({
          success: true,
          result,
        });
      }
    );

    //Tutor's Revenue History
    app.get(
      "/tutorRevenue/:email",
      verifyJWTToken,
      verifyTutor,
      async (req, res) => {
        const email = req.params.email;
        console.log("email", email);
        const result = await paymentHistory
          .find({ tutorEmail: email.toLowerCase() || email.toUpperCase() })
          .toArray();

        if (result.length === 0) {
          return res.status(404).send({ message: "No result found" });
        }

        res.send({ result });
      }
    );
    //-----Tutor Functionalities End-----//

    // Send a ping to confirm a successful connection
    //await client.db("admin").command({ ping: 1 });
    // console.log(
    //   "Pinged your deployment. You successfully connected to MongoDB!"
    // );
  } finally {
    // Ensures that the client will close when you finish/error
    //await client.close();
  }
}
run().catch(console.dir);

// Health check endpoint
app.get("/", (req, res) => {
  res.json({
    success: true,
    message: "eTuitionBD API Server",
    version: "1.0.0",
    status: "running"
  });
});

// 404 handler
app.use((req, res) => {
  res.status(404).json({
    success: false,
    message: "Route not found"
  });
});

// Error handler middleware (must be last)
app.use(errorHandler);

// Graceful shutdown
process.on("SIGTERM", () => {
  console.log("SIGTERM signal received: closing HTTP server");
  process.exit(0);
});

process.on("SIGINT", () => {
  console.log("SIGINT signal received: closing HTTP server");
  process.exit(0);
});

app.listen(port, () => {
  console.log(`🚀 eTuitionBD Server is running on port ${port}`);
  console.log(`📊 Environment: ${process.env.NODE_ENV || "development"}`);
});
